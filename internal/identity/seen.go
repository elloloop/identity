package identity

import (
	"context"
	"encoding/json"
)

// ProjectLook is what a project sets for everything its people see: a name, a mark, a sender, where links open, and
// which messages go out. DescribeProjectSettings lists each with what it may be. Source is "project", or
// "host_default" where the host's staff let the project show the server's values for whatever it leaves empty. With
// "project", an empty value stays empty: nothing shows the server's name by accident, and what needs the value does
// not work until it is set (Surfaces says which).
//
// Name, LogoURL, Color, Support, TermsURL and PrivacyURL are drawn on every mail and page. SenderAddress is on a
// domain the project verified, and is used only while that domain is ready (sender_domains). SenderName and ReplyTo
// complete the From line. TextName is the name a text comes under where the country allows one, and TextDomain the
// domain a text's code is bound to, so a phone offers it to that site alone. LinkBase is where mailed links open: a
// page of the product's own. AuthenticatorName is what an authenticator app shows beside the account.
//
// DefaultLanguage is the last language a message falls back to before the built-in English. Stopped are the kinds
// the project does not send, each one that may be stopped. CodeInSubject puts a code in the subject line, where it
// can be read without opening the mail: a code opens nothing outside the app that asked. LogoHosts are the hosts a
// mark may be served from, the project's own and its companies': a mark from anybody's own server would tell that
// server who opens each page and mail. A company's invitations are held while the reports of the last ReportDays (7)
// are at least ReportsBeforeHold (3) and more than ReportsPerHundred (2) of what it sent in those days.
type ProjectLook struct {
	Source            string   `json:"source"`
	Name              string   `json:"name"`
	LogoURL           string   `json:"logo_url"`
	LogoHosts         []string `json:"logo_hosts"`
	Color             string   `json:"color"`
	Support           string   `json:"support"`
	TermsURL          string   `json:"terms_url"`
	PrivacyURL        string   `json:"privacy_url"`
	SenderAddress     string   `json:"sender_address"`
	SenderName        string   `json:"sender_name"`
	ReplyTo           string   `json:"reply_to"`
	TextName          string   `json:"text_name"`
	TextDomain        string   `json:"text_domain"`
	LinkBase          string   `json:"link_base"`
	AuthenticatorName string   `json:"authenticator_name"`
	DefaultLanguage   string   `json:"default_language"`
	Stopped           []string `json:"stopped"`
	CodeInSubject     bool     `json:"code_in_subject"`
	ReportsBeforeHold int      `json:"reports_before_hold"`
	ReportsPerHundred int      `json:"reports_per_hundred"`
	ReportDays        int      `json:"report_days"`
}

// English is the language the service itself speaks: what is said in no other is said in it.
const English = "en"

// FirstLanguage is the language a project speaks where nobody asked for another: the one it chose, or English.
func (l ProjectLook) FirstLanguage() string {
	if l.DefaultLanguage == "" {
		return English
	}
	return l.DefaultLanguage
}

// TenantLook is what a company adds to its product's look. It is shown at the company's own sign-in page, in its
// invitations and beside its name wherever a sign-in lists what it opens.
//
// Table: tenant_looks
type TenantLook struct {
	ProjectID   string `db:"project_id"`
	TenantID    string `db:"tenant_id"`
	LogoURL     string `db:"logo_url"`
	Help        string `db:"help"`
	Language    string `db:"language"`
	Version     int64  `db:"version"`
	UpdatedBy   string `db:"updated_by"`
	UpdatedAtMs int64  `db:"updated_at_ms"`
}

// Words are a project's own words for one kind of message in one language.
//
// Table: message_words
type Words struct {
	ProjectID   string `db:"project_id"`
	Kind        string `db:"kind"`
	Language    string `db:"language"`
	Subject     string `db:"subject"`
	Body        string `db:"body"`
	Button      string `db:"button"`
	Version     int64  `db:"version"`
	UpdatedBy   string `db:"updated_by"`
	UpdatedAtMs int64  `db:"updated_at_ms"`
}

// Outgoing is one message to one address. News waits here until the relay takes it. A code or a link is sent at
// once, and its row is only the record that it went.
//
// ToAddress is emptied once the relay took the message, and ToDigest stays, by which a later report finds the row.
// ToDomain stays too: the domain of the address, which is nobody's address, so whoever looks after the sending sees
// which mailboxes refuse it. It is empty for a text.
//
// Table: outgoing_messages
type Outgoing struct {
	ID          string          `db:"id"`
	ProjectID   string          `db:"project_id"`
	Kind        string          `db:"kind"`
	Channel     string          `db:"channel"`
	EventID     string          `db:"event_id"`
	UserID      string          `db:"user_id"`
	TenantID    string          `db:"tenant_id"`
	ToAddress   string          `db:"to_address"`
	ToDigest    []byte          `db:"to_digest"`
	ToDomain    string          `db:"to_domain"`
	Language    string          `db:"language"`
	Fields      json.RawMessage `db:"fields"`
	SentFrom    string          `db:"sent_from"`
	CreatedAtMs int64           `db:"created_at_ms"`
	NextTryAtMs int64           `db:"next_try_at_ms"`
	Tries       int32           `db:"tries"`
	SentAtMs    int64           `db:"sent_at_ms"`
	Outcome     string          `db:"outcome"`
}

// Undeliverable is an address that mail does not reach, or whose reader does not want it.
//
// Table: undeliverable_addresses
type Undeliverable struct {
	ProjectID   string `db:"project_id"`
	ToDigest    []byte `db:"to_digest"`
	Domain      string `db:"domain"`
	Reason      string `db:"reason"`
	Times       int32  `db:"times"`
	UntilMs     int64  `db:"until_ms"`
	Detail      string `db:"detail"`
	UpdatedAtMs int64  `db:"updated_at_ms"`
}

// SenderDomain says whether mailboxes will take mail from a project's own address.
//
// Table: sender_domains
type SenderDomain struct {
	ProjectID    string          `db:"project_id"`
	Domain       string          `db:"domain"`
	State        string          `db:"state"`
	Findings     json.RawMessage `db:"findings"`
	CheckedAtMs  int64           `db:"checked_at_ms"`
	ReadySinceMs int64           `db:"ready_since_ms"`
}

// InvitationReport is one invitation somebody did not expect.
//
// Table: invitation_reports
type InvitationReport struct {
	ProjectID    string `db:"project_id"`
	TenantID     string `db:"tenant_id"`
	InvitationID string `db:"invitation_id"`
	ToDigest     []byte `db:"to_digest"`
	ReportedAtMs int64  `db:"reported_at_ms"`
}

// AccountLanguage is the language an account's messages go out in.
//
// Table: account_languages
type AccountLanguage struct {
	ProjectID   string `db:"project_id"`
	UserID      string `db:"user_id"`
	Language    string `db:"language"`
	Chosen      bool   `db:"chosen"`
	UpdatedAtMs int64  `db:"updated_at_ms"`
}

// GoesTo is which address gets a message.
type GoesTo string

const (
	// ToTyped: the address just typed or named in the call. Nothing else is known of whoever reads it.
	ToTyped GoesTo = "typed"
	// ToThat: the address the news is about, such as one a company has just claimed.
	ToThat GoesTo = "that"
	// ToPlace: the address the person is in that company by, and no other of theirs. Where that address is gone,
	// their own addresses instead. So news of one company never lands in a mailbox another company runs.
	ToPlace GoesTo = "place"
	// ToOwn: every address of the person's own, and none a company controls. Where they have none of their own, every
	// address: such an account is its company's to open anyway.
	ToOwn GoesTo = "own"
	// ToAll: every address of the account.
	ToAll GoesTo = "all"
	// ToAdmins: each owner and admin of the company, at the address they are in it by.
	ToAdmins GoesTo = "admins"
	// ToHumanOrAdmins: the owners and admins of the company, as ToAdmins, where the news names one, as for a thing that
	// is the company's own. Where it names none, the person whose thing it is, as ToOwn.
	ToHumanOrAdmins GoesTo = "human_or_admins"
)

// MessageKind is one message a person can get. Channel is "mail" or "text". With is the call, or the event, it is
// written with: a message that tells of an event is written in that event's transaction. Required are the values
// its words must keep. MayStop says a project may stop it.
type MessageKind struct {
	Channel  string
	With     string
	GoesTo   GoesTo
	Required []string
	MayStop  bool
}

// Kinds is every message this service sends a person. A send of a kind that is not here fails the build, and so does
// a kind that carries a code or a link, or tells of the ways in, with MayStop. Wherever this design says somebody
// is told, it is one of these. Every kind may also use: product, support, name, tenant, asked_from, asked_at and
// expires_in. name is the account's name where it has one, and nothing otherwise: never the front of an address.
//
// An address the project keeps only a digest of gets what is sent while it is typed, and no news later: the event
// goes to the product, which shows it in the app.
//
// A code or a link goes to an address also after its reader marked a mail as unwanted, as somebody waits for it. News
// that a project may stop does not.
var Kinds = map[string]MessageKind{
	// Codes and links. Each says what it is for, what asked for it, and never to pass it on.
	"sign_in_code":        {Channel: "mail", With: "StartProof", GoesTo: ToTyped, Required: []string{"code"}},
	"sign_in_code_text":   {Channel: "text", With: "StartProof", GoesTo: ToTyped, Required: []string{"code"}},
	"add_address_code":    {Channel: "mail", With: "StartProof for AddIdentifier", GoesTo: ToTyped, Required: []string{"code", "account"}},
	"add_phone_code_text": {Channel: "text", With: "StartProof for AddIdentifier", GoesTo: ToTyped, Required: []string{"code"}},
	"merge_code":          {Channel: "mail", With: "StartProof for MergeAccounts", GoesTo: ToTyped, Required: []string{"code", "account"}},
	"merge_code_text":     {Channel: "text", With: "StartProof for MergeAccounts", GoesTo: ToTyped, Required: []string{"code"}},
	"invitation":          {Channel: "mail", With: "CreateTenantInvitation", GoesTo: ToTyped, Required: []string{"link", "tenant", "inviter_address", "report_link"}},
	"product_invitation":  {Channel: "mail", With: "InviteUser", GoesTo: ToTyped, Required: []string{"link"}},
	"set_up_account":      {Channel: "mail", With: "ResetManagedAccount", GoesTo: ToTyped, Required: []string{"link", "tenant", "account"}},
	// It may also use asked: who asked for it, where that was not the person, so they know why it came.
	"reset_password":   {Channel: "mail", With: "RequestPasswordReset, until the older calls go", GoesTo: ToTyped, Required: []string{"link"}},
	"existing_account": {Channel: "mail", With: "a sign-up with an address that has an account", GoesTo: ToTyped},

	// News of the ways in. Never stopped.
	"way_added":   {Channel: "mail", With: "AddIdentifier, and a passkey, a password, an authenticator or an app password added", GoesTo: ToOwn, Required: []string{"what"}},
	"way_removed": {Channel: "mail", With: "RemoveIdentifier, and a passkey, a password or an authenticator removed", GoesTo: ToOwn, Required: []string{"what"}},
	// It may also use device and until: which device signed in, and until when it may change none of the ways in.
	"recovery_used":        {Channel: "mail", With: "a sign-in by an address kept for recovery", GoesTo: ToOwn},
	"main_address_changed": {Channel: "mail", With: "UpdateIdentifier", GoesTo: ToAll, Required: []string{"address"}},
	"address_taken_back":   {Channel: "mail", With: "address.taken_back", GoesTo: ToOwn, Required: []string{"tenant"}},
	// Another adult is asked to look after a child too, and every guardian hears who came and who went. guardian is the
	// name of the one who did, as name is always the reader's own.
	"guardian_invitation": {Channel: "mail", With: "InviteGuardian", GoesTo: ToTyped, Required: []string{"link", "inviter", "child"}},
	"guardian_changed":    {Channel: "mail", With: "guardian.added, guardian.removed", GoesTo: ToOwn, Required: []string{"what", "guardian", "child"}},
	// One guardian changed the child's account, and the others hear of it: each of them answers for the child.
	"child_changed": {Channel: "mail", With: "a guardian who changes how a child signs in, or switches off or deletes the account", GoesTo: ToOwn, Required: []string{"what", "guardian", "child"}},
	// Somebody typed an address that its company keeps for nobody, such as a help desk's. It says that it is shared and
	// opens nothing, and carries no code, as many may read it.
	"address_kept":     {Channel: "mail", With: "a page that was given an address kept for nobody (KeepAddress)", GoesTo: ToTyped, Required: []string{"tenant"}},
	"address_offered":  {Channel: "mail", With: "address.offered", GoesTo: ToPlace, Required: []string{"tenant", "address"}},
	"domain_claimed":   {Channel: "mail", With: "domain.verified", GoesTo: ToThat, Required: []string{"tenant"}},
	"directory_waits":  {Channel: "mail", With: "directory.waits", GoesTo: ToThat, Required: []string{"tenant"}},
	"account_released": {Channel: "mail", With: "account.released", GoesTo: ToAll, Required: []string{"tenant", "address"}},
	"accounts_merged":  {Channel: "mail", With: "user.merged", GoesTo: ToAll, Required: []string{"account"}},
	"account_reset":    {Channel: "mail", With: "ResetManagedAccount", GoesTo: ToPlace, Required: []string{"tenant"}},
	// It is written as soon as somebody asks for it. The account waits until then, and signing in keeps it. Without this,
	// whoever is in somebody else's account could have it deleted, and its holder would hear of it when it is gone.
	"account_closing": {Channel: "mail", With: "DeleteMyAccount", GoesTo: ToAll, Required: []string{"until"}},
	// It is written before the account's addresses go, as nothing would find them after.
	"account_closed":        {Channel: "mail", With: "DeleteAccount, and any other end of an account", GoesTo: ToAll},
	"non_human_key_changed": {Channel: "mail", With: "non_human.key_revoked, non_human.key_stopped, and a key somebody else added", GoesTo: ToHumanOrAdmins, Required: []string{"what"}},

	// A program may act for the person from now on, so somebody who did not say yes themselves learns of it. service is
	// where it acts. It may also use until, and as: the non-human identity it acts as.
	"program_connected": {Channel: "mail", With: "program.connected", GoesTo: ToOwn, Required: []string{"program", "service"}},
	// Somebody else ended it, or this service did because a used token of it came again and may be a copy. It may use
	// reason, in the words of whoever ended it. What the person ended themselves, and what ran out, is not told.
	"program_ended": {Channel: "mail", With: "program.ended", GoesTo: ToOwn, Required: []string{"program"}},

	// News of a place in a company.
	"place_ended": {Channel: "mail", With: "member.removed, member.ended", GoesTo: ToPlace, Required: []string{"tenant"}, MayStop: true},
	// Some days before a guest's place ends by itself. count is how many days are left.
	"place_ends_soon": {Channel: "mail", With: "member.ends_soon", GoesTo: ToPlace, Required: []string{"tenant", "count"}, MayStop: true},
	"place_paused":    {Channel: "mail", With: "member.paused", GoesTo: ToPlace, Required: []string{"tenant"}, MayStop: true},
	"place_restored":  {Channel: "mail", With: "member.restored", GoesTo: ToPlace, Required: []string{"tenant"}, MayStop: true},
	// Somebody whom nobody asked learns that the product's staff gave them a place, and as what.
	"place_given": {Channel: "mail", With: "AdminAddTenantAdmin, AdminRecoverTenantOwnership and AdminAddTenantMember", GoesTo: ToPlace, Required: []string{"tenant", "role"}},
	// The company answered whoever asked that it allow a program. what is allowed or refused.
	"program_answered": {Channel: "mail", With: "program.decided", GoesTo: ToPlace, Required: []string{"tenant", "program", "what"}, MayStop: true},
	// The company's rule was changed so that the way they come in by opens it no more. It says how to come in now.
	"door_closed": {Channel: "mail", With: "SetTenantRule", GoesTo: ToPlace, Required: []string{"tenant"}},

	// To a company's owners and admins. Where a message tells of what somebody did, it may use who. It need not, as the
	// product's staff, a directory or the server itself did some of them, and then who is empty.
	"staff_acted":      {Channel: "mail", With: "the audit events staff_change and owner_appointed", GoesTo: ToAdmins, Required: []string{"tenant", "what"}},
	"break_glass_used": {Channel: "mail", With: "break_glass.used", GoesTo: ToAdmins, Required: []string{"tenant"}},
	"sign_in_changed":  {Channel: "mail", With: "sign_in.changed", GoesTo: ToAdmins, Required: []string{"tenant"}},
	"invitations_held": {Channel: "mail", With: "ReportInvitation, at the project's limit", GoesTo: ToAdmins, Required: []string{"tenant"}},
	// The company's own sign-in fails for everybody, or what it is signed with ends in so many days.
	"sign_in_failing": {Channel: "mail", With: "sign_in.failing", GoesTo: ToAdmins, Required: []string{"tenant"}},
	"sign_in_ending":  {Channel: "mail", With: "sign_in.ending", GoesTo: ToAdmins, Required: []string{"tenant", "count"}},
	// More people than the project allows at once were to go, so they wait for a person's word. It may use count.
	"directory_held": {Channel: "mail", With: "directory.held", GoesTo: ToAdmins, Required: []string{"tenant"}},
	"member_left":    {Channel: "mail", With: "member.removed, where they left by themselves", GoesTo: ToAdmins, Required: []string{"tenant"}, MayStop: true},
	"rule_changed":   {Channel: "mail", With: "rule.changed", GoesTo: ToAdmins, Required: []string{"tenant"}, MayStop: true},
	"guests_paused":  {Channel: "mail", With: "rule.shuts_out", GoesTo: ToAdmins, Required: []string{"tenant", "count"}, MayStop: true},
	// Somebody in a session of the account asked the company that made it to let it go by one address. It goes to every
	// address the account has, as that session may be stolen.
	"account_release_asked": {Channel: "mail", With: "account.release_asked", GoesTo: ToAll, Required: []string{"tenant", "address"}},
	"release_asked":         {Channel: "mail", With: "account.release_asked", GoesTo: ToAdmins, Required: []string{"tenant"}, MayStop: true},
	"help_asked":            {Channel: "mail", With: "RequestAdminHelp", GoesTo: ToAdmins, Required: []string{"tenant"}, MayStop: true},
	// Somebody asked that the company allow a program. For one company it goes out once a day, whoever asks.
	"program_asked":       {Channel: "mail", With: "program.asked", GoesTo: ToAdmins, Required: []string{"tenant", "program"}, MayStop: true},
	"invitation_reported": {Channel: "mail", With: "ReportInvitation", GoesTo: ToAdmins, Required: []string{"tenant"}, MayStop: true},
}

// Told is what a message is about.
type Told struct {
	ProjectID string
	EventID   string
	UserID    string
	TenantID  string
	// Typed is the address just typed or named, for a kind that goes there.
	Typed string
	// Language is the one the asking app is in, for a kind sent while a person waits.
	Language string
	Fields   map[string]string
}

// Teller tells people. Tell writes one row of outgoing_messages for each address the kind goes to, in the
// transaction of the change it tells of, so news is never lost between the two and never told of a change that did
// not happen. Written twice for one event and one address, it is one row. A code or a link is not written: Now
// sends it while the caller waits, and fails the call when the relay refuses.
//
// The language is the one the person chose, else the one their app last used, else the company's, else the
// project's default. A kind with no words in it falls back along the same line, and ends at the built-in English.
// A tag with a region falls back to its language alone, pt-BR to pt. An app's language becomes the account's only
// when a proof it started finishes (proof_attempts.language): whoever merely types an address changes nobody's.
//
// Send takes the rows that wait and hands each to the relay, under the project's own address while its domain is
// ready, under the server's only where the project chose that, and otherwise not at all. It empties to_address once
// the relay took the message. A crash between the two sends it again under the same id: news may come twice, and
// is never lost.
//
// Ready says whether a kind could be sent now: whether the project has what sends it, and what it must show. Whoever is
// about to make something that only a message can carry, such as an invitation, asks it first and makes nothing that
// could not arrive. It looks at the project alone, never at an address, so its refusal says nothing about anybody.
//
// MayInvite refuses where a company may not invite an address now: whoever reads it reported an invitation of that
// company, or too many people did. It is asked in the transaction that writes the invitation, after Rules.Hold, so a
// report never crosses with it.
//
// TellDomain is Tell for everybody with an address on a domain, in the transaction in which a company verified it: a
// company now runs their mailbox. The kind is one that goes to ToThat.
type Teller interface {
	Tell(ctx context.Context, kind string, about Told) error
	Now(ctx context.Context, kind string, about Told, secret map[string]string) (Outgoing, error)
	Ready(ctx context.Context, kind string) error
	MayInvite(ctx context.Context, tenantID, address string) error
	TellDomain(ctx context.Context, kind, domain string, about Told) error
}

// Drawn is one message as it leaves.
type Drawn struct {
	From     string
	ReplyTo  string
	Subject  string
	Text     string
	HTML     string
	Language string
}

// Drawer makes a message from words. Check refuses words that leave out a required value, name a value the kind has
// not, or hold the address of a page: the only links in a message are those a value puts there, and those are built
// on the project's LinkBase. Draw fills the words and lays them out in the project's look, with the company's mark
// and name where the message is about one. Every value is written as text, so nothing a person or a company typed is
// read as markup. A company's name and an inviter's note are drawn in a box that says whose words they are.
//
// From says who a message of a channel comes from, as its reader sees it, so an app can say which sender to look for.
// It is empty where nothing is set to send from.
//
// CheckFields says whether the values handed over fit a kind: every required one there, none it does not know, and a
// code or a link in secret alone, as fields are kept. What it finds is a fault of ours. It names the value and never
// says what is in it.
type Drawer interface {
	Draw(ctx context.Context, m Outgoing, secret map[string]string) (Drawn, error)
}

// Look is what a page shows of a project, and of a company where one is involved. A value the project did not set is
// empty. Languages are those it has words in, its default first. Tenant is nil where no company was named, or none that
// is live, so the page of a project says nothing of which companies there are.
type Look struct {
	Name       string
	LogoURL    string
	Color      string
	Support    string
	TermsURL   string
	PrivacyURL string
	Languages  []string
	Tenant     *ShownTenant
}

// ShownTenant is a company as other people see it. Domain is one it verified, its primary one where it has that, and is
// empty where it has none. LogoURL, Help and Language are the parts of its look that may be shown, and are empty, with
// Version 0, where it saved none. Live is false for a company that is suspended, or that nobody has claimed yet.
type ShownTenant struct {
	TenantID    string `db:"tenant_id"`
	Name        string `db:"name"`
	Domain      string `db:"domain"`
	LogoURL     string `db:"logo_url"`
	Help        string `db:"help"`
	Language    string `db:"language"`
	Version     int64  `db:"version"`
	UpdatedAtMs int64  `db:"updated_at_ms"`
	Live        bool   `db:"live"`
}

// Looks says what is shown of a project and of its companies, and what may be. Whoever draws a page or lists companies
// asks it, so a mark, a name and a domain are shown under one rule everywhere.
type Looks interface {
	// Look returns what a page shows. tenantID is empty for a page of the project alone. Whoever asks gets the same.
	Look(ctx context.Context, tenantID string) (Look, error)
	// Shown returns the companies of some ids, by their id. One that is not there is not in it.
	Shown(ctx context.Context, tenantIDs ...string) (map[string]ShownTenant, error)
	// CheckTyped refuses a text that stands beside a product's name in front of other people and could pass for a place
	// to go: an address or a page. It refuses one of more than most characters, one with a character that is not seen,
	// and, unless lines, one on more than one line. field is what the refusal calls it.
	CheckTyped(field, text string, most int, lines bool) error
	// AuthenticatorName is what an authenticator app shows beside an account: what the project set, or its name.
	AuthenticatorName(l ProjectLook) string
}

// Surface is one place where a person sees a name: what it shows today, whose value that is, and the setting that
// changes it. State is "ok", "host" where it shows the server's value, or "missing" where nothing is set.
type Surface struct {
	ID      string
	Shows   string
	From    string
	State   string
	Setting string
}

// SurfaceIDs are the places that are always listed. One more is listed for each provider that is switched on: its
// own screen shows the name of whoever registered the client, so a project on the server's client shows the
// server's name there.
var SurfaceIDs = []string{
	"mail_from", "mail_reply_to", "mail_links", "text_from", "authenticator", "passkey_prompt", "own_pages",
	"invitation_page", "legal_links", "languages",
}
