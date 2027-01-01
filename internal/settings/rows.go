package settings

import (
	"encoding/json"
	"fmt"
	"slices"
	"sync"

	"github.com/elloloop/identity/internal/identity"
)

// Format is the form a text of a setting has.
type Format string

// The formats the settings of this package use. FormatNone is a text whose form its row says in words.
const (
	FormatNone        Format = ""
	FormatEmail       Format = "email"
	FormatHostname    Format = "hostname"
	FormatHTTPSURL    Format = "https_url"
	FormatCallingCode Format = "calling_code"
)

// Bounds are the least and the most a number may be.
type Bounds struct{ Least, Most int64 }

// Row is one setting: where it is in a project's configuration, what it changes, and what it may be. The kind of its
// value comes from its Go type, and its default from DefaultWays and DefaultLook, so neither is said twice.
//
// Words are the only values a text, or each member of a list, may have. A text may also be empty where its default is.
// Longest is the most characters of a text, or of each member of a list, and Most the most members of one.
type Row struct {
	Path    string
	Says    string
	Words   []string
	Bounds  *Bounds
	Longest int
	Most    int
	Format  Format
}

func between(least, most int64) *Bounds { return &Bounds{Least: least, Most: most} }

// allWays are the ways a project may allow, in the order a person is offered them.
func allWays() []string {
	return []string{
		identity.WayEmailCode, identity.WayPhoneCode, identity.WayPassword, identity.WayPasskey,
		identity.WayProvider, identity.WayCompany, identity.WayAuthenticator, identity.WayRecoveryCode,
	}
}

// doorWays are the ways a door may name.
func doorWays() []string {
	return slices.DeleteFunc(allWays(), func(way string) bool { return way == identity.WayRecoveryCode })
}

// Rows lists every setting of the sections ways and look: the one list the catalog shows and the writers check
// against. A test fails for a setting without a row, and for a row without a setting.
func Rows() []Row {
	rows := waysRows()
	rows = append(rows, timesRows()...)
	rows = append(rows, programsRows()...)
	rows = append(rows, ruleRows()...)
	return append(rows, lookRows()...)
}

func waysRows() []Row {
	return []Row{
		{
			Path:  "ways.allowed",
			Says:  "The ways people may sign in here. A company may take fewer, never more. At least one of them must open an account by itself: a code, a password, a passkey, a provider or a company's own sign-in. A way that is left out is offered nowhere from then on, and a change that would leave a company nobody could enter is refused. company is in the list exactly when company_sign_in is on.",
			Words: allWays(),
		},
		{Path: "ways.two_steps", Says: "Asks everybody for two steps at every sign-in, whatever their company asks. It needs a passkey, a company's own sign-in or an authenticator among the ways allowed."},
		{Path: "ways.max_emails", Says: "How many email addresses of their own a person may have on one account. Addresses a company gave do not count.", Bounds: between(1, 20)},
		{Path: "ways.max_phones", Says: "How many phone numbers of their own a person may have on one account. 0: none.", Bounds: between(0, 10)},
		{Path: "ways.max_providers", Says: "How many accounts at providers, such as Google or Apple, a person may have on one account. 0: none.", Bounds: between(0, 20)},
		{Path: "ways.app_passwords", Says: "Lets people make passwords for programs that can show no sign-in page, such as a mail program. A company may turn it off for its own people."},
		{
			Path:  "ways.basic_auth",
			Says:  "What a program may sign in with where it knows only an address and a password. app_passwords: only a password made for that program. tenant_password_too: also the password of an account a company made, where that company asks for one step. A person's own password never serves.",
			Words: []string{basicAuthAppPasswords, basicAuthTenantPassword},
		},
		{
			Path:  "ways.companies",
			Says:  "Who may make a company. none: nobody, the product has none. people: anybody who is signed in. staff: only the product's staff. none is refused while the project has a company.",
			Words: []string{companiesNone, companiesPeople, companiesStaff},
		},
		{
			Path:  "ways.domains_verified_by",
			Says:  "Who proves that a domain is a company's. companies: the company, by a record in the domain's DNS. staff: only the product's staff.",
			Words: []string{domainsByCompanies, domainsByStaff},
		},
		{Path: "ways.company_sign_in", Says: "Lets a company connect its own sign-in (OpenID Connect or SAML), and its people come in by it."},
		{
			Path:  "ways.admins_may_change",
			Says:  "The fields of its own rule a company's owners and admins may change, such as members.two_steps. A field that is left out is fixed for them. Empty: only the product's staff change a company's rule. It is the list a new company starts with, and the product's staff may give one company another.",
			Words: RuleNames(),
		},
		{
			Path:  "ways.own_addresses",
			Says:  "Which addresses count as a person's own. any: every address. public_mail: only one at a public mail provider. Any other address is then somebody's, such as an employer's: it signs nobody in by itself, and enters only the company on its domain.",
			Words: []string{ownAny, ownPublicMail},
		},
		{Path: "ways.address_in_tokens", Says: "Puts a person's address into the tokens and events an app gets. Off: no token and no event carries one."},
		{Path: "ways.addresses_listed", Says: "Shows people's addresses to the members and admins of their company. Off: no list of members, and no list of the caller's companies, carries one."},
		{
			Path:  "ways.addresses_kept",
			Says:  "What is kept of addresses. all: each as it is. digest_of_work: one that is not the person's own is kept only as its domain and a keyed digest, which nobody can read back or mail, and the person types it each time it is proved. It needs own_addresses public_mail and a server with a key for secrets, and can only change while the project has no address.",
			Words: []string{keptAll, keptDigestOfWork},
		},
		{Path: "ways.domain_addresses_before_staff", Says: "How many accounts of people may have addresses on a domain before the product's staff, and no longer a company alone, must agree that the domain becomes that company's.", Bounds: between(0, 100000)},
		{
			Path:    "ways.mail_domains",
			Says:    "The product's own domains under which its mail service gives a company one, such as mail.example for acme.mail.example. Only a call with the project's credential mail_host makes and removes such a domain, and nobody signs up with an address there. None may be a public mail provider's, or be or lie above a domain a company has verified. One is taken off only once no company has a domain under it.",
			Longest: 253, Most: 20, Format: FormatHostname,
		},
		{Path: "ways.directory_hold_above", Says: "How many people a company's directory may switch off, delete or move within directory_hold_seconds. Everybody after that waits for an admin's yes. 0: each one waits. A company may set a number of its own.", Bounds: between(0, 100000)},
		{Path: "ways.non_human_key_max_age_seconds", Says: "The longest a key of a non-human identity may live, in seconds. A company may ask for less.", Bounds: between(hourSeconds, 366*daySeconds)},
		{Path: "ways.rule_tries_a_day", Says: "How many times in a day a company may try a rule to see whom it would shut out.", Bounds: between(1, 1000)},
		{Path: "ways.tenant_apps", Says: "How many apps of its own a company may add for its people to open with their login here. 0: none.", Bounds: between(0, 1000)},
		{Path: "ways.attached_unused_days", Says: "After how many days without use a phone or an address attached to an account a company made stops signing in. There is no never, as numbers change hands.", Bounds: between(1, 3650)},
		{Path: "ways.merge_accounts", Says: "Lets a person merge two accounts of their own here. Turn it on once the product acts on the event user.merged: until then it loses what it kept under the account that went. Of the people who run a project only an owner changes this."},
	}
}

func timesRows() []Row {
	return []Row{
		{Path: "ways.times.recent_seconds", Says: "How new one of a person's own ways must be for a change to the ways in, in seconds.", Bounds: between(60, hourSeconds)},
		{Path: "ways.times.proof_seconds", Says: "How long a proof that was begun, such as a code that was sent, may be answered, in seconds.", Bounds: between(60, hourSeconds)},
		{Path: "ways.times.one_call_seconds", Says: "How long a finished proof serves the one call it was made for, in seconds.", Bounds: between(60, hourSeconds)},
		{Path: "ways.times.replay_seconds", Says: "How long the same right answer gets the same session again, and a refresh token that was used is answered again with both answers good, in seconds. One that comes again later ends its session, unless nothing that was given out for it was ever used: then its answer was lost, and it is answered with a new one. At 0 none is answered again, and one that comes again always ends its session.", Bounds: between(0, identity.LongestReplaySeconds)},
		{Path: "ways.times.tenant_token_seconds", Says: "How long a company's token lasts, in seconds. Until it ends, somebody who was taken out may still be let in by an app that asks nobody.", Bounds: between(60, hourSeconds)},
		{Path: "ways.times.tenant_account_token_seconds", Says: "How long the token of an account a company made lasts, in seconds. At most tenant_token_seconds.", Bounds: between(30, hourSeconds)},
		{Path: "ways.times.new_address_days", Says: "For how many days a password still finds an account by an address that was taken back, so that its holder can sign in and add another.", Bounds: between(0, 365)},
		{Path: "ways.times.break_glass_seconds", Says: "How long the token of an owner who came in past their company's rule lasts, in seconds.", Bounds: between(60, hourSeconds)},
		{Path: "ways.times.directory_hold_seconds", Says: "The time over which the people a directory switches off, deletes or moves are counted against directory_hold_above, in seconds.", Bounds: between(60, daySeconds)},
		{Path: "ways.times.proof_kept_seconds", Says: "How long an ended proof is kept, in seconds. At least proof_seconds and one_call_seconds together.", Bounds: between(hourSeconds, 30*daySeconds)},
		{Path: "ways.times.events_kept_days", Says: "For how many days an event is kept once it was delivered.", Bounds: between(1, 365)},
		{Path: "ways.times.request_kept_seconds", Says: "How long the client_request_id of a call is remembered, so that a repeat does nothing twice, in seconds.", Bounds: between(hourSeconds, 30*daySeconds)},
		{Path: "ways.times.setup_code_seconds", Says: "How long a set-up code lasts that an admin hands to a person with no mailbox, in seconds.", Bounds: between(300, 7*daySeconds)},
		{Path: "ways.times.audit_kept_days", Says: "For how many days an audit event is kept.", Bounds: between(30, 3660)},
		{Path: "ways.times.digest_key_days", Says: "For how many days the key from before still finds addresses kept as a digest, once a new key was made. An address that was not proved again by then is taken back, and its holder proves it once more.", Bounds: between(1, 365)},
		{Path: "ways.times.phone_quiet_days", Says: "After how many days without use a phone number needs a second way beside it, as it may be somebody else's by then.", Bounds: between(1, 3650)},
		{Path: "ways.times.recovery_hold_days", Says: "For how many days a session that got an account back changes nothing about its ways in.", Bounds: between(0, 30)},
		{Path: "ways.times.directory_token_before_seconds", Says: "How long a directory's token from before still works once a new one was made, in seconds, so that the new one can be put into the directory first. 0: it ends at once.", Bounds: between(0, 30*daySeconds)},
	}
}

// programsRows are what the project says of programs that act for people.
func programsRows() []Row {
	return []Row{
		{Path: "ways.programs.on", Says: "Lets programs, such as a coding tool or an assistant, act for people here once a person said yes to one. Off: no program acts for anybody, and what people allowed before does not work either. Of the people who run a project only an owner changes this."},
		{
			Path:  "ways.programs.known_by",
			Says:  "How a program may make itself known. address: by a web address that serves a document about it, which proves whose it is. registration: it registers itself when it is first used, which proves nothing. app: the product's staff or a company's admins registered it. Empty: no program is taken.",
			Words: []string{identity.ProgramByAddress, identity.ProgramByRegistration, identity.ProgramByApp},
		},
		{Path: "ways.programs.registered_web", Says: "Lets a program that registered itself have its answer at a web address. Off: its answer goes only to the computer the person sits at, so that nobody can send somebody a link that hands their account to a stranger's site."},
		{Path: "ways.programs.codes", Says: "Lets a program with no browser show a code, which the person types in here. In a company its rule must allow that too."},
		{Path: "ways.programs.tokens_by_hand", Says: "Lets people make a token by hand, for a program that can open no browser. In a company its rule must allow that too."},
		{Path: "ways.programs.token_seconds", Says: "How long an access token of a program is good, in seconds. Until it ends, a service that asks nobody may still take one from a program that was stopped.", Bounds: between(60, 600)},
		{Path: "ways.programs.longest_days", Says: "How long a person's yes to a program may last, in days. 0: until somebody ends it. A company may ask for less.", Bounds: between(0, 3650)},
		{Path: "ways.programs.unused_days", Says: "After how many days without use a person's yes to a program ends.", Bounds: between(1, 365)},
		{Path: "ways.programs.by_hand_days", Says: "The longest a token made by hand may be good, in days.", Bounds: between(1, 366)},
		{Path: "ways.programs.most_grants", Says: "How many programs one person may have said yes to at one time. The same program on another computer, or in another company, counts again.", Bounds: between(1, 1000)},
		{Path: "ways.programs.registrations_an_hour", Says: "How many programs may register themselves from one network within an hour.", Bounds: between(1, 1000)},
	}
}

// ruleRows are the parts of the rule a new company starts with.
func ruleRows() []Row {
	rows := []Row{
		{Path: "ways.default_rule.guests_allowed", Says: "Lets companies have guests."},
		{
			Path:  "ways.default_rule.guests_elsewhere",
			Says:  "Where a company's people may be guests by an address on its domains. anywhere, or nowhere. Which companies by name is each company's own to say.",
			Words: []string{identity.GuestsElsewhereAnywhere, identity.GuestsElsewhereNowhere},
		},
		{Path: "ways.default_rule.guests_end_after_days", Says: "After how many days a guest's place ends unless it is renewed. 0: it does not end by itself.", Bounds: between(0, 3650)},
		{Path: "ways.default_rule.app_passwords_allowed", Says: "Lets a company's people use passwords made for programs. ways.app_passwords must be on."},
		{Path: "ways.default_rule.password_min_length", Says: "The shortest password of an account a company makes. 0: the project's own shortest. Fewer than that changes nothing.", Bounds: between(0, 72)},
		{
			Path:  "ways.default_rule.address_ways",
			Says:  "The ways an address on a company's domains may be proved by, there and elsewhere: a code to it, a provider that address_providers names, or the company's own sign-in. Empty: a code to it, and the company's own sign-in once one is on.",
			Words: []string{identity.WayEmailCode, identity.WayProvider, identity.WayCompany},
		},
		{Path: "ways.default_rule.address_providers", Says: "The providers that may prove an address on a company's domains, by their names here. Empty: none of them does, so provider in address_ways needs one named here.", Longest: 64, Most: 20},
		{
			Path:  "ways.default_rule.non_human.may_add",
			Says:  "Who in a company may add a non-human identity. nobody, owners_and_admins, or members. Left out: owners_and_admins.",
			Words: []string{identity.NonHumanAddNobody, identity.NonHumanAddOwnersAdmins, identity.NonHumanAddMembers},
		},
		{Path: "ways.default_rule.non_human.max_key_age_seconds", Says: "The longest a key of a company's non-human identity may live, in seconds: an hour at least, and at most non_human_key_max_age_seconds. 0: as long as that.", Bounds: between(0, 366*daySeconds)},
		{Path: "ways.default_rule.non_human.networks", Says: "The networks a non-human identity may call from, as prefixes such as 203.0.113.0/24. Empty: any.", Longest: 43, Most: 100},
		{Path: "ways.default_rule.non_human.owner_within_seconds", Says: "How lately the person who answers for a non-human identity must have been in the company for its keys to work, in seconds: an hour at least. 0: it is not asked.", Bounds: between(0, 366*daySeconds)},
		{
			Path:  "ways.default_rule.programs.allowed",
			Says:  "Which programs may act for a company's people. any. known: those known by a web address of their own, and apps. listed: only those the company allowed by name. nobody. What a company says of one program goes before this.",
			Words: []string{identity.ProgramsAny, identity.ProgramsKnown, identity.ProgramsListed, identity.ProgramsNobody},
		},
		{Path: "ways.default_rule.programs.changes_allowed", Says: "Lets programs do what changes something. Off: they only read."},
		{Path: "ways.default_rule.programs.longest_seconds", Says: "How long a person's yes to a program lasts at most in a company, in seconds: 300 at least. 0: as long as ways.programs.longest_days says.", Bounds: between(0, 3650*daySeconds)},
		{Path: "ways.default_rule.programs.tokens_by_hand_allowed", Says: "Lets a company's people make tokens by hand. ways.programs.tokens_by_hand must be on."},
		{Path: "ways.default_rule.programs.codes_allowed", Says: "Takes programs that show a code to type on another screen. ways.programs.codes must be on."},
		{Path: "ways.default_rule.programs.any_network", Says: "Lets programs call from networks the rule does not name for people. Off: a program on somebody's own computer works where they do, and one that runs elsewhere does not."},
		{Path: "ways.default_rule.programs.non_human_allowed", Says: "Lets a program act as a non-human identity of the person who said yes."},
		{Path: "ways.default_rule.programs.guests_allowed", Says: "Lets a company's guests use programs there."},
		{Path: "ways.default_rule.programs.group_ids", Says: "The groups whose members may use programs. They are each company's own to name, so here it is empty: everybody the rest lets."},
	}
	for _, door := range []struct{ name, who string }{
		{"members", "members, admins and owners"},
		{"guests", "guests"},
		{"ours", "everybody who belongs by an address on the company's own domains, in place of the rule for members or guests. Left out: there is no such rule"},
		{"children", "children whom a member of the company manages, in place of the rule for members. Left out: there is no such rule"},
	} {
		rows = append(rows, doorRows("ways.default_rule."+door.name, door.who)...)
	}
	return rows
}

// doorRows are the parts of the rule for one kind of person at a company's door.
func doorRows(path, who string) []Row {
	who = " This is the rule for " + who + "."
	return []Row{
		{Path: path + ".ways", Says: "The ways that open the door. Empty: every way the project allows. A recovery code is taken wherever an authenticator is, and is not named." + who, Words: doorWays()},
		{Path: path + ".providers", Says: "The providers that count, by their names here. Empty: every one." + who, Longest: 64, Most: 20},
		{
			Path:  path + ".address",
			Says:  "Which address must be proved. any: none in particular. the_one_they_belong_by: the one their place hangs on. on_our_domains: one on a domain of the company. Empty is any." + who,
			Words: []string{identity.AddressAny, identity.AddressTheOneTheyBelong, identity.AddressOnOurDomains},
		},
		{Path: path + ".two_steps", Says: "Asks for two steps." + who},
		{Path: path + ".again_after_seconds", Says: "After how long the steps must be done again, in seconds: 300 at least. 0: they last as long as the session." + who, Bounds: between(0, 366*daySeconds)},
		{Path: path + ".idle_seconds", Says: "After how long without use the company closes, in seconds: 300 at least. 0: it does not." + who, Bounds: between(0, 366*daySeconds)},
		{Path: path + ".verified_phone", Says: "Asks for a phone number that was proved. The project must allow phone_code." + who},
		{Path: path + ".phone_calling_codes", Says: "The countries whose numbers count, as calling codes without the plus. Empty: any. verified_phone must be on for them." + who, Longest: 4, Most: 250, Format: FormatCallingCode},
		{Path: path + ".own_way_too", Says: "Asks for a way of the person's own beside the company's, so that whoever runs the company's mail cannot come in as them." + who},
		{Path: path + ".takes_other_tenants_steps", Says: "Takes a second step that was done for another company, whichever it is." + who},
		{Path: path + ".takes_steps_of_tenant_ids", Says: "Which companies' second steps are taken. It is each company's own to say, so here it is empty." + who},
		{Path: path + ".networks", Says: "The networks people may come from, as prefixes such as 203.0.113.0/24. Empty: any." + who, Longest: 43, Most: 100},
	}
}

func lookRows() []Row {
	return []Row{
		{
			Path:  "look.source",
			Says:  "What people see where a value below is empty. project: nothing, and what needs the value does not work until it is set. host_default: the server's value, which owners may choose only where the server lets them.",
			Words: []string{SourceProject, SourceHost},
		},
		{Path: "look.name", Says: "The product's name, as it is on every mail, text and page.", Longest: 80},
		{Path: "look.logo_url", Says: "The address of the product's mark, on one of logo_hosts.", Longest: 2048, Format: FormatHTTPSURL},
		{Path: "look.logo_hosts", Says: "The hosts a mark may be served from: the product's own, and its companies'. A mark from another server would tell that server who opens each mail.", Longest: 253, Most: 20, Format: FormatHostname},
		{Path: "look.color", Says: "The colour of buttons and lines, as a number sign and six hexadecimal digits, such as #1a73e8.", Longest: 7},
		{Path: "look.support", Says: "Where a person asks for help: an email address, or the https address of a page.", Longest: 2048},
		{Path: "look.terms_url", Says: "The page with the terms of service.", Longest: 2048, Format: FormatHTTPSURL},
		{Path: "look.privacy_url", Says: "The page with the privacy policy.", Longest: 2048, Format: FormatHTTPSURL},
		{Path: "look.sender_address", Says: "The address mail comes from. It is on a domain the project verified, or on a name below one, and is used only while the records of that domain pass.", Longest: 254, Format: FormatEmail},
		{Path: "look.sender_name", Says: "The name beside the sender's address.", Longest: 80},
		{Path: "look.reply_to", Says: "Where an answer to a mail goes. Empty: to the sender.", Longest: 254, Format: FormatEmail},
		{Path: "look.text_name", Says: "The name a text comes under, in countries that allow one: letters, digits and spaces, with one letter at least.", Longest: 11},
		{Path: "look.text_domain", Says: "The website a code in a text is for, so that a phone offers the code there and nowhere else.", Longest: 253, Format: FormatHostname},
		{Path: "look.link_base", Says: "The product's own page that mailed links open. The link's path and token are put behind it.", Longest: 2048, Format: FormatHTTPSURL},
		{Path: "look.authenticator_name", Says: "What an authenticator app shows beside the account. It holds no colon.", Longest: 64},
		{Path: "look.default_language", Says: "The language of a message for somebody whose own is not known or not there, as a tag such as de or pt-BR. Empty: English.", Longest: 35},
		{Path: "look.stopped", Says: "The kinds of message the product does not send. Only news about places and admin work may be stopped, and nothing that carries a code or tells of the ways in.", Words: stoppable()},
		{Path: "look.code_in_subject", Says: "Puts a code in the subject of its mail, where it can be read without opening the mail."},
		{Path: "look.reports_before_hold", Says: "From how many reports in report_days on a company's invitations may be held.", Bounds: between(1, 1000)},
		{Path: "look.reports_per_hundred", Says: "How many reports in a hundred invitations sent are too many. Both numbers must be passed for a hold.", Bounds: between(0, 100)},
		{Path: "look.report_days", Says: "Over how many days reports and invitations are counted. What was sent is kept for 30 days.", Bounds: between(1, 30)},
	}
}

// stoppable are the kinds of message a project may stop.
func stoppable() []string {
	var kinds []string
	for name, kind := range identity.Kinds {
		if kind.MayStop {
			kinds = append(kinds, name)
		}
	}
	slices.Sort(kinds)
	return kinds
}

// Default returns the default of the setting at path, as JSON. It is what is in force where a project says nothing.
func Default(path string) (json.RawMessage, error) {
	value, there := valueAt(defaultTree(), path)
	if !there {
		return nil, fmt.Errorf("there is no setting %s", path)
	}
	return json.Marshal(value)
}

var defaultTree = sync.OnceValue(func() map[string]any {
	tree, _ := settingsTree(Defaults())
	return tree
})
