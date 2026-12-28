package apps

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// What a registration may hold. The contract names the same numbers.
const (
	maxNameRunes          = 200
	maxRedirects          = 16
	maxURIBytes           = 2048
	maxLines              = 32
	maxACSURLs            = 8
	maxAppRole            = 64
	maxServices           = 20
	minAccessSeconds      = 60
	defaultAccessSeconds  = 3600
	renewingAccessSeconds = 300
	minIDTokenSeconds     = 60
	maxIDTokenSeconds     = 3600
	defaultIDTokenSeconds = 300
	minSessionSeconds     = 300
	maxSessionSeconds     = 43_200
	defaultSessionSeconds = 3600
)

// What the contract names no number for: how old a proof an app may ask for, and what a SAML app may say of itself. An
// entity id is counted in bytes, as the index that finds it takes no more.
const (
	maxFreshSeconds     = 365 * 24 * 60 * 60
	maxEntityID         = 1024
	maxCertificateBytes = 16 << 10
	minRSABits          = 2048
)

// The scopes an app may ask for.
const (
	ScopeOpenID  = "openid"
	ScopeProfile = "profile"
	ScopeEmail   = "email"
	ScopeGroups  = "groups"
	ScopeRoles   = "roles"
)

// Registration is an app as its owner sets it.
type Registration struct {
	Name                   string
	RedirectURIs           []string
	PostLogoutRedirectURIs []string
	Scopes                 []string
	RequirePKCE            bool
	RequireConsent         bool
	AccessTokenSeconds     int64
	IDTokenSeconds         int64
	Disabled               bool

	Kind           string
	Lines          []identity.AppAccess
	LaunchURL      string
	LogoURL        string
	SignOutURL     string
	TwoSteps       bool
	FreshSeconds   int32
	SessionSeconds int32
	// SAML is set for KindSAML and only then.
	SAML *SAMLSettings
	// ActsAt are the services where the app may act for people, and the most it may ask for in each.
	ActsAt []identity.ProgramReach

	// idle says that the app that is there asks for no scope, and may stay without one.
	idle bool
}

// SAMLSettings is what a SAML app says of itself, as apps.saml keeps it.
type SAMLSettings struct {
	EntityID string   `json:"entity_id"`
	ACSURLs  []string `json:"acs_urls"`
	// NameID is what the app knows a person by: "id" or "address".
	NameID string `json:"name_id"`
	// CertificatePEM is the certificate the app signs its requests with, or empty for one that signs none.
	CertificatePEM string `json:"certificate_pem,omitempty"`
}

// The two names a SAML app can know a person by.
const (
	NameIDAccount = "id"
	NameIDAddress = "address"
)

// filled returns a registration with its defaults in it and its words trimmed, so that what is checked is what is
// saved. most is the longest an access token of the project may last. A SAML app is given no token, so what it says of
// them is not kept.
func filled(r Registration, most int64) Registration {
	r.Name = strings.TrimSpace(r.Name)
	if r.Kind == "" {
		r.Kind = KindOIDC
	}
	if r.Kind == KindSAML {
		r.Scopes, r.RequirePKCE, r.AccessTokenSeconds, r.IDTokenSeconds = []string{ScopeOpenID}, false, 0, 0
	}
	if r.SessionSeconds == 0 {
		r.SessionSeconds = defaultSessionSeconds
	}
	if r.IDTokenSeconds == 0 {
		r.IDTokenSeconds = defaultIDTokenSeconds
	}
	if r.AccessTokenSeconds == 0 {
		r.AccessTokenSeconds = min(defaultAccessSeconds, most)
	}
	return r
}

// check refuses a registration that contradicts itself. It takes a filled one. Whether its groups and people are the
// owner's is checkLines'.
//
// Every refusal of it names the field and never repeats what was sent, as that may be a key or a secret pasted there
// by mistake.
func check(r Registration, clientType, tenantID string, most int64, markHosts []string) error {
	if r.Kind != KindOIDC && r.Kind != KindSAML && r.Kind != KindGate {
		return badSetting("kind: no such kind of app")
	}
	if err := checkClient(r, clientType, most); err != nil {
		return err
	}
	if r.Kind == KindGate && clientType != store.ClientConfidential {
		return badSetting("type: a gate asks with its secret, so its client must be confidential")
	}
	if r.FreshSeconds < 0 || r.FreshSeconds > maxFreshSeconds {
		return badSetting("fresh_seconds: from 0 to " + strconv.Itoa(maxFreshSeconds))
	}
	if r.SessionSeconds < minSessionSeconds || r.SessionSeconds > maxSessionSeconds {
		return badSetting("session_seconds: from " + strconv.Itoa(minSessionSeconds) + " to " + strconv.Itoa(maxSessionSeconds))
	}
	if r.Kind == KindSAML {
		if err := checkSAML(r.SAML); err != nil {
			return err
		}
	} else if r.SAML != nil {
		return badSetting("saml: only an app that speaks SAML has these settings")
	}
	if err := checkReach(r); err != nil {
		return err
	}
	if err := checkLinesShape(r.Lines, tenantID); err != nil {
		return err
	}
	return checkAddresses(r, markHosts)
}

func badSetting(say string) error {
	return identity.Refuse(connect.CodeInvalidArgument, refusal.AppSettingsInvalid, say)
}

// checkClient refuses what the protocol does not allow of a client.
func checkClient(r Registration, clientType string, most int64) error {
	if clientType != store.ClientConfidential && clientType != store.ClientPublic {
		return badSetting("type: confidential or public")
	}
	if !goodName(r.Name) {
		return badSetting("name: from 1 to " + strconv.Itoa(maxNameRunes) +
			" characters, on one line, with none that is not seen, and not written like a mail address")
	}
	if r.Kind == KindSAML {
		if len(r.RedirectURIs) > 0 {
			return badSetting("redirect_uris: an app that speaks SAML has saml.acs_urls in their place")
		}
	} else if len(r.RedirectURIs) == 0 {
		return badSetting("redirect_uris: at least one address is needed")
	}
	if err := checkReturns("redirect_uris", r.RedirectURIs); err != nil {
		return err
	}
	if err := checkReturns("post_logout_redirect_uris", r.PostLogoutRedirectURIs); err != nil {
		return err
	}
	if err := checkScopes(r); err != nil {
		return err
	}
	// A SAML app has no code that somebody else could trade.
	if clientType == store.ClientPublic && !r.RequirePKCE && r.Kind != KindSAML {
		return badSetting("require_pkce: a public client must require it")
	}
	if r.AccessTokenSeconds < minAccessSeconds || r.AccessTokenSeconds > most {
		return badSetting("access_token_seconds: from " + strconv.Itoa(minAccessSeconds) + " to " + strconv.FormatInt(most, 10))
	}
	if r.IDTokenSeconds < minIDTokenSeconds || r.IDTokenSeconds > maxIDTokenSeconds {
		return badSetting("id_token_seconds: from " + strconv.Itoa(minIDTokenSeconds) + " to " + strconv.Itoa(maxIDTokenSeconds))
	}
	return nil
}

func checkReturns(field string, addresses []string) error {
	if len(addresses) > maxRedirects || repeats(addresses) {
		return badSetting(field + ": at most " + strconv.Itoa(maxRedirects) + " addresses, each once")
	}
	for _, address := range addresses {
		if !goodReturn(address) {
			return badSetting(field + ": each is https, or http on 127.0.0.1 or [::1], with no fragment, no user and no wildcard")
		}
	}
	return nil
}

// checkScopes refuses scopes no app may ask for. One that acts for people may ask for none: it signs nobody in then.
func checkScopes(r Registration) error {
	if len(r.Scopes) == 0 && (len(r.ActsAt) > 0 || r.idle) {
		return nil
	}
	if repeats(r.Scopes) || !slices.Contains(r.Scopes, ScopeOpenID) {
		return badSetting("scopes: openid is needed, and each stands there once; none at all is for an app that acts for people")
	}
	for _, scope := range r.Scopes {
		switch scope {
		case ScopeOpenID, ScopeProfile, ScopeEmail, ScopeGroups, ScopeRoles:
		default:
			return badSetting("scopes: only openid, profile, email, groups and roles")
		}
	}
	return nil
}

// checkReach refuses services that are named twice, or that an app of its kind cannot act at. Whether they are the
// project's is checkServices'.
func checkReach(r Registration) error {
	if r.Kind == KindSAML && len(r.ActsAt) > 0 {
		return badSetting("acts_at: an app that speaks SAML acts for nobody")
	}
	if len(r.ActsAt) > maxServices {
		return badSetting("acts_at: at most " + strconv.Itoa(maxServices) + " services")
	}
	resources := make([]string, len(r.ActsAt))
	for i, at := range r.ActsAt {
		resources[i] = at.Resource
		if repeats(at.Scopes) {
			return badReach(i, "each scope stands there once")
		}
	}
	if repeats(resources) {
		return badSetting("acts_at: each service stands there once")
	}
	return nil
}

func badReach(i int, say string) error {
	return badSetting("acts_at, service " + strconv.Itoa(i+1) + ": " + say)
}

// repeats says whether a value is in a list twice.
func repeats(values []string) bool {
	seen := make(map[string]bool, len(values))
	for _, value := range values {
		if seen[value] {
			return true
		}
		seen[value] = true
	}
	return false
}

// goodName says whether a name may stand on the page that asks somebody to sign in. Whoever reads it must see all of
// it, in the order it is written, or one app could be made to read as another. The two joiners that some scripts are
// written with are taken after a letter or a mark.
func goodName(name string) bool {
	if name == "" || !utf8.ValidString(name) || utf8.RuneCountInString(name) > maxNameRunes {
		return false
	}
	before := ' '
	for _, r := range name {
		if r == '\u200c' || r == '\u200d' {
			if !unicode.In(before, unicode.L, unicode.M, unicode.S) {
				return false
			}
		} else if unseen(r) {
			return false
		}
		before = r
	}
	return !identity.ReadsAsMailbox(name)
}

// unseen says whether a character breaks the line, or is not drawn and may change how others are.
func unseen(r rune) bool {
	return unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp, unicode.Other_Default_Ignorable_Code_Point)
}

// goodReturn says whether a browser may be sent back to an address: it is https, or http on this machine itself. It
// names no fragment and no wildcard. What is taken reads back as it was written, so it can be compared as it is.
func goodReturn(address string) bool {
	return !strings.ContainsAny(address, "#*") && readAddress(address) != nil
}

// readAddress reads an address a browser may be sent to. It returns nil for one that is not https, or http on this
// machine by its number, for one that names a user, and for one that programs may read in different ways.
func readAddress(address string) *url.URL {
	odd := func(r rune) bool { return r <= ' ' || r > '~' || r == '\\' }
	if len(address) > maxURIBytes || strings.ContainsFunc(address, odd) {
		return nil
	}
	u, err := url.Parse(address)
	if err != nil || u.User != nil || u.String() != address {
		return nil
	}
	odd = func(r rune) bool { return !plain(r) && !strings.ContainsRune(":[]", r) }
	if u.Hostname() == "" || strings.HasSuffix(u.Host, ":") || strings.ContainsFunc(u.Host, odd) {
		return nil
	}
	if port := u.Port(); port != "" {
		if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
			return nil
		}
	}
	here := u.Hostname() == "127.0.0.1" || u.Hostname() == "::1"
	if u.Scheme == "https" || u.Scheme == "http" && here {
		return u
	}
	return nil
}

// checkAddresses refuses the app's own addresses where they are on a host that is not known to be the app's, and a
// mark on a host the project does not name. So nobody makes this service send words about people elsewhere, or show a
// picture that tells its owner who looked.
func checkAddresses(r Registration, markHosts []string) error {
	returns := r.RedirectURIs
	if r.SAML != nil {
		returns = slices.Concat(returns, r.SAML.ACSURLs)
	}
	var hosts []string
	for _, address := range returns {
		if u := readAddress(address); u != nil {
			hosts = append(hosts, strings.ToLower(u.Host))
		}
	}
	if r.LaunchURL != "" && !onHost(r.LaunchURL, hosts) {
		return identity.Refuse(connect.CodeInvalidArgument, refusal.AppHostInvalid,
			"launch_url: an https address on a host, with its port, that a return address of the app names")
	}
	if r.SignOutURL != "" && (!onHost(r.SignOutURL, hosts) || !goodReturn(r.SignOutURL)) {
		return identity.Refuse(connect.CodeInvalidArgument, refusal.AppHostInvalid,
			"sign_out_url: an https address on a host, with its port, that a return address of the app names, with no fragment")
	}
	if !goodMark(r.LogoURL, markHosts) {
		return identity.Refuse(connect.CodeInvalidArgument, refusal.AppMarkInvalid,
			"logo_url: an https address on a host the project names for marks")
	}
	return nil
}

// goodMark says whether an address is the mark of an app that may be shown, or none. It is asked when an app is saved and
// again when it is shown, as the project may have taken the host off its list since.
func goodMark(address string, hosts []string) bool {
	return address == "" || onHost(address, hosts) && goodReturn(address)
}

// onHost says whether an address is https and on one of hosts, which are in lower case and with a port where they have
// one. A host under one of them is another host.
func onHost(address string, hosts []string) bool {
	u := readAddress(address)
	return u != nil && u.Scheme == "https" && slices.Contains(hosts, strings.ToLower(u.Host))
}

// checkLinesShape refuses lines that say nothing sure. No line is fine, and opens the app for nobody. So are two equal
// ones: the first decides, and the second is never reached.
func checkLinesShape(lines []identity.AppAccess, tenantID string) error {
	if len(lines) > maxLines {
		return badLine("access: at most " + strconv.Itoa(maxLines) + " lines")
	}
	for i, line := range lines {
		at := "access, line " + strconv.Itoa(i+1) + ": "
		switch line.WhoKind {
		case WhoEveryone:
			if line.Who != "" {
				return badLine(at + "everyone, or somebody named, and not both")
			}
		case WhoGroup, WhoHuman:
			if line.Who == "" {
				return badLine(at + "the group or the person has no id")
			}
		case WhoRole:
			if !ownerHasRole(line.Who, tenantID) {
				return badLine(at + "no such role: a tenant has guest, member, admin and owner, and a project has admin and owner")
			}
		default:
			return badLine(at + "it names nobody")
		}
		if !goodAppRole(line.AppRole) {
			return badLine(at + "app_role: at most " + strconv.Itoa(maxAppRole) + ` letters, digits, "-", "_" and "."`)
		}
	}
	return nil
}

func badLine(say string) error {
	return identity.Refuse(connect.CodeInvalidArgument, refusal.AppLineInvalid, say)
}

// ownerHasRole says whether there is such a role in a company, or in the project where tenantID is empty.
func ownerHasRole(role, tenantID string) bool {
	switch role {
	case identity.RoleAdmin, identity.RoleOwner:
		return true
	case identity.RoleGuest, identity.RoleMember:
		return tenantID != ""
	}
	return false
}

func goodAppRole(role string) bool {
	return len(role) <= maxAppRole && !strings.ContainsFunc(role, func(r rune) bool { return !plain(r) })
}

// plain says whether a character is a letter or a digit of ASCII, or one of "-", "_" and ".".
func plain(r rune) bool {
	return 'a' <= r && r <= 'z' || 'A' <= r && r <= 'Z' || '0' <= r && r <= '9' || strings.ContainsRune("-_.", r)
}

// checkSAML refuses SAML settings an answer could not be sent by.
func checkSAML(saml *SAMLSettings) error {
	if saml == nil {
		return badSetting("saml: an app that speaks SAML needs these settings")
	}
	odd := func(r rune) bool { return unseen(r) || unicode.IsSpace(r) }
	if saml.EntityID == "" || len(saml.EntityID) > maxEntityID || !utf8.ValidString(saml.EntityID) || strings.ContainsFunc(saml.EntityID, odd) {
		return badSetting("saml.entity_id: from 1 to " + strconv.Itoa(maxEntityID) + " bytes, with no space and no character that is not seen")
	}
	if len(saml.ACSURLs) == 0 || len(saml.ACSURLs) > maxACSURLs || repeats(saml.ACSURLs) {
		return badSetting("saml.acs_urls: from 1 to " + strconv.Itoa(maxACSURLs) + " addresses, each once")
	}
	for _, address := range saml.ACSURLs {
		if !goodReturn(address) || !strings.HasPrefix(address, "https://") {
			return badSetting("saml.acs_urls: each is https, with no fragment, no user and no wildcard")
		}
	}
	if saml.NameID != NameIDAccount && saml.NameID != NameIDAddress {
		return badSetting("saml.name_id: " + NameIDAccount + " or " + NameIDAddress)
	}
	if saml.CertificatePEM != "" && !goodCertificate(saml.CertificatePEM) {
		return badSetting("saml.certificate_pem: one certificate and nothing else, with an RSA key of " + strconv.Itoa(minRSABits) +
			" bits or more, or an ECDSA key on P-256 or P-384")
	}
	return nil
}

// goodCertificate says whether a text is one certificate, whose key can check what an app signs. One that is past its
// time is good: its owner gave it by hand, and only its key counts.
func goodCertificate(text string) bool {
	text = strings.TrimSpace(text)
	// The reader passes over what it cannot read, such as half of a private key, and that would be kept with the rest.
	alone := strings.HasPrefix(text, "-----BEGIN CERTIFICATE-----") && strings.Count(text, "-----BEGIN ") == 1
	if len(text) > maxCertificateBytes || !alone {
		return false
	}
	block, rest := pem.Decode([]byte(text))
	if block == nil || len(block.Headers) > 0 || len(rest) > 0 {
		return false
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return false
	}
	switch key := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		return key.N.BitLen() >= minRSABits
	case *ecdsa.PublicKey:
		return key.Curve == elliptic.P256() || key.Curve == elliptic.P384()
	}
	return false
}

// rows makes the rows of a registration. The client keeps its id, its type, its secret, its revision and when it was
// made, and the app what was seen of it. A list of the client that holds nothing is empty and never nil, as it is read.
func rows(client Registered, r Registration, tenantID, by string, nowMs int64) Registered {
	c := client.Client
	c.Name, c.Disabled = r.Name, r.Disabled
	c.RedirectURIs = append([]string{}, r.RedirectURIs...)
	c.PostLogoutRedirectURIs = append([]string{}, r.PostLogoutRedirectURIs...)
	c.Scopes = append([]string{}, r.Scopes...)
	c.RequirePKCE, c.RequireConsent = r.RequirePKCE, r.RequireConsent
	c.AccessTokenSeconds, c.IDTokenSeconds = r.AccessTokenSeconds, r.IDTokenSeconds
	c.UpdatedAtMs = nowMs

	a := client.App
	a.ProjectID, a.ClientID, a.TenantID = c.ProjectID, c.ID, tenantID
	a.Kind, a.LaunchURL, a.LogoURL, a.SignOutURL = r.Kind, r.LaunchURL, r.LogoURL, r.SignOutURL
	a.TwoSteps, a.FreshSeconds, a.SessionSeconds = r.TwoSteps, r.FreshSeconds, r.SessionSeconds
	a.SAML = json.RawMessage(`{}`)
	if r.SAML != nil {
		a.SAML, _ = json.Marshal(r.SAML) // never fails: it is made of strings
	}
	a.ActsAt, _ = json.Marshal(append([]identity.ProgramReach{}, r.ActsAt...)) // never fails: it is made of strings
	a.UpdatedBy, a.UpdatedAtMs = by, nowMs

	lines := make([]identity.AppAccess, len(r.Lines))
	for i, line := range r.Lines {
		line.ProjectID, line.ClientID, line.Position = c.ProjectID, c.ID, int32(i) //nolint:gosec // G115: check takes maxLines at most.
		lines[i] = line
	}
	return Registered{Client: c, App: a, Lines: lines}
}
