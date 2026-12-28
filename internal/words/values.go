package words

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/elloloop/identity/internal/identity"
)

// form is how a value is handed over, and so how it is drawn.
type form int

const (
	// asText is a text this service made itself. It is shown as it is.
	asText form = iota
	// asTyped is what a person or a company typed. It is cleaned, cut to its length and kept from becoming a link.
	asTyped
	// asCode is the code itself: digits or letters with nothing between them.
	asCode
	// asLink is the token of a link. The words place the link, and never see its address.
	asLink
	// asPage is a link to a page of the project's that asks who is there (signedIn). Nobody hands over anything for it.
	asPage
	// asWord is one word of a fixed list, drawn as the phrase the language has for it ("<value>.<word>").
	asWord
	// asBrowser is the User-Agent of whoever asked, drawn as a browser and a system out of a fixed list.
	asBrowser
	// asTime is a time in milliseconds, drawn in UTC.
	asTime
	// asWait is a number of seconds, drawn as minutes, hours or days.
	asWait
	// asCount is a whole number.
	asCount
	// asNamed is what somebody is known by: an address, and for whoever has none a username, a name or the domain of
	// their company. An address is shown as it is, and anything else as what a person typed.
	asNamed
	// asWho is asNamed, or Staff, drawn as the language's phrase for the product's staff.
	asWho
	// asHost is the host a program proved to be its own. Where it proved none, the language's phrase for that stands in
	// its place, so that a program's name is never shown as if somebody had checked it.
	asHost
)

// Staff is what a caller hands over as "who" where the product's staff did it. No address and no username reads so.
const Staff = "@staff"

// Value is one thing the words of a message may name in braces. Name, Meaning and Example are what ListMessageKinds
// shows. Example is also what a preview and a test hand over in the value's place, so it is in the form the value has.
type Value struct {
	Name    string
	Meaning string
	Example string
	form    form
	// longest is the most characters that are shown of what a person typed.
	longest int
	// quoted says that what was typed is drawn in quotation marks, so that it never reads as words of this service.
	quoted bool
	// none is the phrase that stands where nothing of what was typed can be read. People and programs choose their names,
	// and one that nobody can see must not keep the reader from being told.
	none string
}

// secret says whether a value is handed over beside the fields of a message and never among them: they are kept.
func (v Value) secret() bool { return v.form == asCode || v.form == asLink }

// ofLook says whether a value comes from the project's look, whatever a caller hands over.
func (v Value) ofLook() bool { return v.Name == "product" || v.Name == "support" || v.form == asPage }

// values are all of them. A field of a message that is not here is a fault of whoever sent it.
var values = map[string]Value{
	"product":         {Meaning: "The product's name, from its settings.", form: asText},
	"support":         {Meaning: "Where a person asks for help, from the product's settings. A page is named in the foot of the mail, never in the words.", form: asText},
	"name":            {Meaning: "The person's own name, where their account has one. A line that names it is left out where it has none.", Example: "Alice Smith", form: asTyped, longest: identity.MostHumanName},
	"tenant":          {Meaning: "The company's name, as its people typed it.", Example: "Acme", form: asTyped, longest: identity.MostTenantName, quoted: true},
	"project":         {Meaning: "The project that whoever is invited is to own, as it was named.", Example: "Acme", form: asTyped, longest: identity.MostTenantName, quoted: true},
	"asked_from":      {Meaning: "The browser and system that asked.", Example: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36", form: asBrowser},
	"asked_at":        {Meaning: "When it was asked, in UTC.", Example: "1767276000000", form: asTime},
	"expires_in":      {Meaning: "How long the code or the link works.", Example: "600", form: asWait},
	"code":            {Meaning: "The code. The words name it in the body only. Whether a mail's subject begins with it is a setting of the product.", Example: "123456", form: asCode},
	"link":            {Meaning: "The one button. The words give it a line of its own.", Example: "example", form: asLink},
	"report_link":     {Meaning: "The way to say that an invitation was not expected. The words give it a line of its own.", Example: "example", form: asLink},
	"account":         {Meaning: "The account it is about, by an address, a username or a name. Words that bring a code say “the account {account}”, as an account without an address reads “the account that asked for it”.", Example: "alice@acme.example", form: asNamed, longest: identity.MostHumanName},
	"address":         {Meaning: "The address it is about.", Example: "alice@acme.example", form: asNamed, longest: identity.MostHumanName},
	"inviter":         {Meaning: "The name of whoever invites.", Example: "Dana Jones", form: asTyped, longest: identity.MostHumanName},
	"inviter_address": {Meaning: "The address whoever invites is in the company by. For one who has none it is the company's web address or its name.", Example: "dana@beta.example", form: asNamed, longest: identity.MostHumanName},
	"role":            {Meaning: "What the person will be in the company.", Example: "member", form: asWord},
	"note":            {Meaning: "What whoever invites wrote. It is always drawn in the company's box, and never in the words.", Example: "Welcome to the team", form: asTyped, longest: 500},
	"what":            {Meaning: "What changed.", Example: "passkey", form: asWord},
	"which":           {Meaning: "Which one of them, such as the name a passkey was given.", Example: "Laptop", form: asTyped, longest: 80},
	"who":             {Meaning: "Who did it: an owner or an admin by the address they are in the company by, or the product's staff.", Example: "bob@acme.example", form: asWho, longest: identity.MostHumanName},
	"reason":          {Meaning: "Why, as whoever did it wrote it.", Example: "Asked for by the owner on the phone", form: asTyped, longest: identity.MostReason},
	"count":           {Meaning: "How many.", Example: "3", form: asCount},
	"asked":           {Meaning: "Who asked for it, where that was not the person.", Example: "admin", form: asWord},
	"device":          {Meaning: "The device that signed in.", Example: "Chrome on macOS", form: asText},
	"until":           {Meaning: "Until when it lasts, in UTC. For a program it is not there where nothing but an end ends it.", Example: "1767535200000", form: asTime},
	"program":         {Meaning: "The name of a program. It is the program's own word or that of whoever set it up, and nobody checked it.", Example: "Build machine", form: asTyped, longest: mostProgramName, quoted: true, none: "program.none"},
	"host":            {Meaning: "The host of the web address that a program has proved to be its own, or that it proved none. The words always name it, as a name alone says nothing of who a program is.", Example: "agent.example", form: asHost},
	"service":         {Meaning: "Where a program acts, as the product's staff named it.", Example: "Notes", form: asTyped, longest: mostProgramName},
	"as":              {Meaning: "Whom a program acts as, where that is not the person.", Example: "Night report", form: asTyped, longest: mostProgramName},
	"why":             {Meaning: "Why a program may not act any more.", Example: "ended_by_company", form: asWord},
	"child":           {Meaning: "The name a child is shown by.", Example: "Sam Smith", form: asTyped, longest: identity.MostHumanName, none: "name.none"},
	"guardian":        {Meaning: "The name of whoever looks after a child from now on, does not any more, or changed the child's account.", Example: "Bob Jones", form: asTyped, longest: identity.MostHumanName, none: "name.none"},
}

// mostProgramName is the most characters that are shown of the name of a program, of where it acts, and of whom it
// acts as.
const mostProgramName = 100

// always are the values every kind may use.
var always = []string{"product", "support", "name", "tenant", "asked_from", "asked_at", "expires_in"}

// mailOnly are those of them that the words of a text cannot name: it says the code, the product and how long the code
// works, and has no room for more.
var mailOnly = []string{"support", "name", "tenant", "asked_from", "asked_at"}

// askedByOthers are the kinds that somebody else asks for than whoever reads them. Which browser an admin uses is
// nobody's news, so their words cannot name it.
var askedByOthers = []string{"invitation", "product_invitation", "set_up_account", "guardian_invitation"}

// extra are the values a kind may use beside those and beside the ones it requires.
//
// "who" is empty for somebody the company knows by no address and no name, so the kinds that name it stand here too.
var extra = map[string][]string{
	"sign_in_code":          {"link"},
	"add_address_code":      {"link"},
	"merge_code":            {"link"},
	"invitation":            {"inviter", "role", "note"},
	"product_invitation":    {"inviter", "project"},
	"reset_password":        {"asked"},
	"way_added":             {"which"},
	"way_removed":           {"which"},
	"recovery_used":         {"device", "until"},
	"account_released":      {"who"},
	"non_human_key_changed": {"which"},
	"staff_acted":           {"who", "reason"},
	"break_glass_used":      {"who"},
	"sign_in_changed":       {"who"},
	"directory_held":        {"count"},
	"member_left":           {"who"},
	"place_ends_soon":       {"until"},
	"rule_changed":          {"who"},
	"help_asked":            {"account"},
	"release_asked":         {"account"},
	"program_connected":     {"link", "host", "as", "until"},
	"program_ended":         {"host", "service", "why", "reason"},
	"program_answered":      {"host", "reason"},
	"program_asked":         {"host", "account"},
	"invitation_reported":   {"address"},
}

// examples stand in for a value's own example in a kind whose message would make no sense with that one.
var examples = map[string]map[string]string{
	"invitation":            {"expires_in": "604800"},
	"product_invitation":    {"expires_in": "604800"},
	"guardian_invitation":   {"expires_in": "604800"},
	"guardian_changed":      {"what": "guardian_added"},
	"child_changed":         {"what": "child_password_set"},
	"set_up_account":        {"expires_in": "604800"},
	"reset_password":        {"expires_in": "3600"},
	"non_human_key_changed": {"what": "key_revoked", "which": "Night report"},
	"staff_acted":           {"what": "domain_changed", "who": Staff},
	"program_ended":         {"reason": "We look at every program first"},
	"program_answered":      {"what": identity.ProgramAllowed, "reason": "It may read, and change nothing"},
}

// strangers are the kinds whose reader may be somebody else than the holder of the account. The account's name is left
// out of them, as they would show it to whoever has the mailbox.
var strangers = []string{
	"add_address_code", "merge_code", "invitation", "product_invitation", "guardian_invitation", "address_kept",
}

// words of the fixed lists. Each has a phrase in every language that ships.
var fixed = map[string][]string{
	"role":  {"owner", "admin", "member", "guest"},
	"asked": {"admin"},
	"what": {
		// A way into an account.
		"email", "phone", "username", "provider", "company", "password", "passkey", "authenticator", "recovery_codes",
		"app_password", "attached_phone", "attached_address",
		// A key of a non-human identity.
		"key_added", "key_revoked", "key_stopped",
		// What the product's staff did to a company.
		"owner_appointed", "member_added", "member_removed", "member_paused", "member_restored", "role_changed",
		"rule_changed", "sign_in_changed", "domain_changed", "look_cleared", "account_released", "account_reset",
		"tenant_suspended", "tenant_restored", "address_given", "address_kept",
		"address_freed", "app_removed", "app_key_changed",
		// The same, to the company's own sign-in.
		"draft_made", "draft_changed", "turned_on", "turned_off", "removed", "domain_dropped",
		// The same, to the directory that keeps the company's people.
		"token_rotated", "token_revoked", "hold_above", "let_go", "kept",
		// What a company said of a program.
		identity.ProgramAllowed, identity.ProgramRefused,
		// Who looks after a child.
		"guardian_added", "guardian_removed",
		// What one of them did to the child's account.
		"child_password_set", "child_username_changed", "child_passkeys_reset", "child_switched_off", "child_switched_on",
		"child_deleted",
	},
	// The ends of a program's grant that a person is told of: what they ended themselves and what ran out is not among
	// them.
	"why": {
		"ended_by_company", "ended_by_project", "program_refused", "shut_out", "renewal_reused", "code_reused",
		"service_removed", "app_removed",
	},
}

// Group is the kinds that belong together on a list, and whose built-in words are written together.
type Group struct {
	ID    string
	Kinds []string
}

// Groups are every kind in the order a list shows them. A test holds them to identity.Kinds.
var Groups = []Group{
	{ID: "codes", Kinds: []string{
		"sign_in_code", "sign_in_code_text", "add_address_code", "add_phone_code_text", "merge_code", "merge_code_text",
		"invitation", "product_invitation", "guardian_invitation", "set_up_account", "reset_password", "existing_account",
		"address_kept",
	}},
	{ID: "ways", Kinds: []string{
		"way_added", "way_removed", "recovery_used", "main_address_changed", "address_taken_back", "address_offered",
		"domain_claimed", "directory_waits", "account_release_asked", "account_released", "accounts_merged", "account_reset",
		"account_closing", "account_closed", "guardian_changed", "child_changed", "non_human_key_changed", "program_connected",
		"program_ended",
	}},
	{ID: "places", Kinds: []string{
		"place_ends_soon", "place_ended", "place_paused", "place_restored", "place_given", "door_closed", "program_answered",
	}},
	{ID: "admins", Kinds: []string{
		"staff_acted", "break_glass_used", "sign_in_changed", "sign_in_failing", "sign_in_ending", "directory_held",
		"invitations_held", "member_left", "rule_changed", "guests_paused", "release_asked", "help_asked",
		"invitation_reported", "program_asked",
	}},
}

// valueOf returns a value for one kind, with its name and the form and the example that fit the kind.
func valueOf(kind, name string) Value {
	v := values[name]
	v.Name = name
	if name == "link" && slices.Contains(signedIn, kind) {
		v.form = asPage
	}
	if name == "inviter" && kind == "guardian_invitation" {
		v.none = "name.none" // Nothing else in it says who asks, so the line is always there.
	}
	if example, ok := examples[kind][name]; ok {
		v.Example = example
	}
	return v
}

// ValuesOf returns what the words of a kind may name: the required ones first, then those of its own, then those of
// every kind. It is empty for a kind that is not listed.
func ValuesOf(kind string) []Value {
	k, ok := identity.Kinds[kind]
	if !ok {
		return nil
	}
	var names []string
	for _, name := range slices.Concat(k.Required, extra[kind], always) {
		if slices.Contains(names, name) || k.Channel == "text" && slices.Contains(mailOnly, name) ||
			name == "asked_from" && slices.Contains(askedByOthers, kind) {
			continue
		}
		names = append(names, name)
	}
	found := make([]Value, len(names))
	for i, name := range names {
		found[i] = valueOf(kind, name)
	}
	return found
}

// CheckFields says whether what a caller hands over fits its kind, so that one who forgets a value learns it in their
// own test and no message goes out with a gap. fields are what is kept with a message, and secret what is not: the
// code, and the tokens of its links. What it finds is a fault of ours, and names fields only, never what is in them.
//
// A value that is empty counts as one that is not there.
func CheckFields(kind string, fields, secret map[string]string) error {
	k, ok := identity.Kinds[kind]
	if !ok {
		return fmt.Errorf("no message of the kind %q", kind)
	}
	taken := takenBy(kind)
	for _, name := range slices.Sorted(maps.Keys(fields)) {
		if v, ok := taken[name]; ok && v.secret() {
			return fmt.Errorf("%s stands among the fields of a message of the kind %s, and those are kept", name, kind)
		}
		if err := checkValue(kind, taken, name, fields[name]); err != nil {
			return err
		}
	}
	for _, name := range slices.Sorted(maps.Keys(secret)) {
		if v, ok := taken[name]; ok && !v.secret() {
			return fmt.Errorf("%s of a message of the kind %s is no secret", name, kind)
		}
		if err := checkValue(kind, taken, name, secret[name]); err != nil {
			return err
		}
	}
	for _, name := range k.Required {
		// What stands for them where there is none is in valuesFor.
		if name == "inviter_address" || name == "account" && takesCode(kind) {
			continue
		}
		v, handed := valueOf(kind, name), fields
		if v.secret() {
			handed = secret
		}
		if handed[name] == "" && !v.ofLook() {
			return fmt.Errorf("a message of the kind %s needs %s", kind, name)
		}
	}
	return nil
}

// takesCode says whether a message brings a code. The account such a one names is the one that asked for it, and a
// session that came in by a passkey has no address to name it by.
func takesCode(kind string) bool { return slices.Contains(identity.Kinds[kind].Required, "code") }

// takenBy returns what a caller may hand over for a kind: what its words may name, and more. Whoever sends a message
// fills the values of every kind, also those that this one does not name. A link with a token takes where it leads:
// "page" is the page it opens where that is not the kind's own, and "redirect" is where that page sends the person
// after.
func takenBy(kind string) map[string]Value {
	taken := make(map[string]Value)
	for _, name := range always {
		taken[name] = valueOf(kind, name)
	}
	for _, v := range ValuesOf(kind) {
		taken[v.Name] = v
	}
	if taken["link"].secret() {
		taken["page"] = Value{Name: "page", form: asText}
		taken["redirect"] = Value{Name: "redirect", form: asText}
	}
	return taken
}

// checkValue says whether a kind takes a value of that name and whether it is in its form.
func checkValue(kind string, taken map[string]Value, name, given string) error {
	v, ok := taken[name]
	if !ok || v.form == asPage {
		return fmt.Errorf("a message of the kind %s has no %s", kind, name)
	}
	if given != "" && !v.ofLook() && !v.fits(given) {
		return fmt.Errorf("%s of a message of the kind %s is not in its form", name, kind)
	}
	return nil
}

// fits says whether what was handed over for a value is in the form the value has. What a person typed may be anything,
// as it is cleaned before it is shown.
func (v Value) fits(given string) bool {
	switch v.form {
	case asText:
		return utf8.ValidString(given) && !strings.ContainsFunc(given, unicode.IsControl)
	case asWord:
		return slices.Contains(fixed[v.Name], given)
	case asCode:
		return !strings.ContainsFunc(given, func(r rune) bool {
			return (r < '0' || r > '9') && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z')
		})
	case asHost:
		return !strings.ContainsFunc(given, func(r rune) bool { // A letter of another script can look like one of these.
			return (r < '0' || r > '9') && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && r != '-' && r != '.' && r != ':'
		})
	case asTime, asWait:
		n, err := strconv.ParseUint(given, 10, 63)
		return err == nil && n > 0
	case asCount:
		_, err := strconv.ParseUint(given, 10, 63)
		return err == nil
	}
	return true
}

// CheckFields is the package's, for whoever holds the Service.
func (s *Service) CheckFields(kind string, fields, secret map[string]string) error {
	return CheckFields(kind, fields, secret)
}

// exampleOf returns what a preview and a test hand over in place of real values. The code in it is the same for
// everybody and was never kept for a proof, so it opens nothing, and the links lead to a page that knows no such token.
// It was asked now, so a preview shows today.
func exampleOf(kind, tenantName string, nowMs int64) (fields, secret map[string]string) {
	fields, secret = make(map[string]string), make(map[string]string)
	for _, v := range ValuesOf(kind) {
		switch {
		case v.ofLook():
			// The look gives these to an example as it does to a real message.
		case v.secret():
			secret[v.Name] = v.Example
		case v.Name == "asked_at":
			fields[v.Name] = strconv.FormatInt(nowMs, 10)
		case v.Name == "until":
			fields[v.Name] = strconv.FormatInt(nowMs+(72*time.Hour).Milliseconds(), 10)
		case v.Name == "tenant" && tenantName != "":
			fields[v.Name] = tenantName
		default:
			fields[v.Name] = v.Example
		}
	}
	return fields, secret
}

// valuesFor returns each value of a message as the reader sees it in one language. What a person typed is cleaned
// (plain) and kept from becoming a link (unlinked). A value that is not there is not in the result, so that a line
// which names it can be left out. Links are not in it: the words only place them.
//
// The product's name and where to ask for help come from the look alone. A page to ask for help at is left to the foot.
// A User-Agent that was handed over empty is a browser nobody knows, which is more than nothing said of who asked. The
// one of an admin who asked for the reader is not shown.
//
// An invitation of somebody the company knows by no address comes from the company itself, by its name. A program whose
// host is not there proved none, and is drawn so. An account that asked for a code and has no address to show is the one
// that asked.
func (l *Library) valuesFor(kind string, fields, secret map[string]string, look identity.ProjectLook, language string) (map[string]string, error) {
	drawn := make(map[string]string)
	if look.Name != "" {
		drawn["product"] = look.Name
	}
	for _, v := range ValuesOf(kind) {
		given, handed := fields[v.Name]
		switch {
		case v.Name == "support" && lookMailbox(look.Support):
			drawn[v.Name] = look.Support
			continue
		case v.ofLook(), v.form == asLink:
			continue
		case v.Name == "name" && slices.Contains(strangers, kind):
			continue
		case v.form == asCode:
			given = secret[v.Name]
		case v.form == asBrowser && (!handed || fields["asked"] != ""):
			continue
		}
		if given == "" && v.form != asBrowser && v.form != asHost {
			continue
		}
		text, err := l.valueIn(language, v, given)
		if err != nil {
			return nil, err
		}
		if text != "" {
			drawn[v.Name] = text
		}
	}
	if company := drawn["tenant"]; kind == "invitation" && drawn["inviter_address"] == "" && company != "" {
		drawn["inviter_address"] = company
	}
	if _, named := takenBy(kind)["account"]; named && takesCode(kind) && drawn["account"] == "" {
		asked, err := l.phrase(language, "account.none", nil)
		if err != nil {
			return nil, err
		}
		drawn["account"] = asked
	}
	return drawn, nil
}

// innerQuotes turns the double quotation marks of every script into the single ones that stand inside of a pair.
var innerQuotes = strings.NewReplacer(`"`, "'", "“", "‘", "”", "’", "„", "‚", "‟", "‛", "«", "‹", "»", "›",
	"「", "『", "」", "』", "﹁", "﹃", "﹂", "﹄", "｢", "『", "｣", "』", "〝", "‘", "〞", "’", "〟", "‚", "＂", "＇", "⹂", "‚")

// valueIn draws one value in a language. It is empty where nothing is left of what was typed.
func (l *Library) valueIn(language string, v Value, given string) (string, error) {
	if !v.fits(given) {
		return "", fmt.Errorf("the value %s of a message is not in its form", v.Name)
	}
	switch v.form {
	case asTyped:
		text := unlinked(plain(given, v.longest, v.Name == "note"))
		switch {
		case text == "" && v.none != "":
			return l.phrase(language, v.none, nil)
		case text == "" || !v.quoted:
			return text, nil
		}
		// In quotation marks a name never reads as part of the sentence around it. One of its own would end them early.
		return l.phrase(language, "quoted", map[string]string{"name": innerQuotes.Replace(text)})
	case asNamed, asWho:
		if v.form == asWho && given == Staff {
			return l.phrase(language, "who.staff", nil)
		}
		// An address stays as it is, so that it can be copied. Whatever else stands here is a name somebody typed.
		if text := plain(given, len(given), false); lookMailbox(text) {
			return text, nil
		}
		return unlinked(plain(given, v.longest, false)), nil
	case asHost:
		if given == "" {
			return l.phrase(language, "host.none", nil)
		}
		return unlinked(given), nil
	case asWord:
		return l.phrase(language, v.Name+"."+given, nil)
	case asBrowser:
		return l.askedFrom(language, given)
	case asTime:
		return l.writeTime(language, given)
	case asWait:
		return l.writeWait(language, given)
	}
	return given, nil
}
