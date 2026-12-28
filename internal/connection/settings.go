package connection

import (
	"cmp"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/netguard"
)

// Settings is what the settings column of a connection holds. OIDC or SAML is set, as the protocol says.
type Settings struct {
	OIDC     *OIDCSettings `json:"oidc,omitempty"`
	SAML     *SAMLSettings `json:"saml,omitempty"`
	Health   Health        `json:"health"`
	Provider Provider      `json:"provider,omitzero"`
}

// Provider is what the server itself knows of whose accounts people come in with: which provider it is, and when it was
// first tried here. A name or a rule that changes leaves it as it is, and so does being off for a while.
type Provider struct {
	ID      string `json:"id"`
	SinceMs int64  `json:"since_ms"`
}

// OIDCSettings is a provider that speaks OpenID Connect. AddressClaim is empty for "email". MustMatch are claims an
// answer must carry with exactly these values, which tie the connection to one organisation.
type OIDCSettings struct {
	Issuer       string            `json:"issuer"`
	ClientID     string            `json:"client_id"`
	AddressClaim string            `json:"address_claim,omitempty"`
	MustMatch    map[string]string `json:"must_match,omitempty"`
}

// SAMLSettings is a provider that speaks SAML. Where MetadataURL is set the metadata is read from there, and again by
// the clock (ReadAtMs), so a certificate the provider changes is known before the old one ends.
type SAMLSettings struct {
	MetadataXML string `json:"metadata_xml"`
	MetadataURL string `json:"metadata_url,omitempty"`
	ReadAtMs    int64  `json:"read_at_ms,omitempty"`
}

// Health is what the server itself knows of a connection that does not work. Why is empty while it does. Unseen is a
// fault only a sign-in meets, so a look at the provider that finds nothing does not end it. CertDays is the last warning
// that was given of a certificate that ends.
type Health struct {
	Why      string `json:"why,omitempty"`
	Unseen   bool   `json:"unseen,omitempty"`
	SinceMs  int64  `json:"since_ms,omitempty"`
	ToldAtMs int64  `json:"told_at_ms,omitempty"`
	CertDays int    `json:"cert_days,omitempty"`
}

const (
	// longestName is how many characters the name of a connection may have. It stands on a button.
	longestName = 100
	// mostToMatch is how many claims a connection may ask an answer for.
	mostToMatch = 10
)

// The claims that say which organisation an answer of a shared issuer is of.
const (
	googleOrganisation    = "hd"
	microsoftOrganisation = "tid"
	slackOrganisation     = "https://slack.com/team_id"
)

// row is the settings as the table keeps them.
func (s Settings) row() (json.RawMessage, error) { return json.Marshal(s) }

// readSettings reads the settings of a connection. They must be those of its protocol and of no other: a connection
// that could be read in two ways is a fault.
func readSettings(c identity.SignInConnection) (Settings, error) {
	var set Settings
	if err := json.Unmarshal(c.Settings, &set); err != nil {
		return Settings{}, fmt.Errorf("reading the settings of the connection %s: %w", c.ID, err)
	}
	if !speaks(set, c.Protocol) {
		return Settings{}, fmt.Errorf("the settings of the connection %s are not those of its protocol %q", c.ID, c.Protocol)
	}
	return set, nil
}

// speaks says whether settings are those of a protocol, and of that one alone.
func speaks(set Settings, protocol string) bool {
	switch protocol {
	case ProtocolOIDC:
		return set.OIDC != nil && set.SAML == nil
	case ProtocolSAML:
		return set.SAML != nil && set.OIDC == nil
	default:
		return false
	}
}

// checkSaving says what is wrong with a connection somebody sends, before anything is read or asked of the outside,
// and returns it tidied, with the spaces around its values gone. What the company has already is not asked here.
func checkSaving(in Saving) (Saving, error) {
	in.Name, in.Secret = strings.TrimSpace(in.Name), strings.TrimSpace(in.Secret)
	switch {
	case in.Name == "" || utf8.RuneCountInString(in.Name) > longestName || !onOneLine(in.Name):
		return Saving{}, refuseSetting("The name must have 1 to " + strconv.Itoa(longestName) + " characters, on one line.")
	case !speaks(in.Settings, in.Protocol):
		return Saving{}, refuseSetting("Exactly one of OpenID Connect and SAML must be there.")
	case !slices.Contains([]string{"", StateDraft, StateOn, StateOff}, in.State):
		return Saving{}, refuseSetting("The state is none that a connection can have.")
	case in.ID != "" && in.ExpectedVersion == 0:
		return Saving{}, refuseSetting("A change must say which version of the connection it was made from.")
	}
	if in.Protocol == ProtocolOIDC {
		o, err := checkOIDC(*in.Settings.OIDC)
		if err != nil {
			return Saving{}, err
		}
		in.Settings.OIDC = &o
		return in, nil
	}
	if in.Secret != "" {
		return Saving{}, refuseSetting("SAML has no client secret.")
	}
	set, err := checkSAML(*in.Settings.SAML)
	if err != nil {
		return Saving{}, err
	}
	in.Settings.SAML = &set
	return in, nil
}

// checkSAML says what is wrong with the settings of a SAML provider. Where it has an address what is read there
// counts, so what was pasted beside it is left out.
func checkSAML(set SAMLSettings) (SAMLSettings, error) {
	set.MetadataURL, set.MetadataXML = strings.TrimSpace(set.MetadataURL), strings.TrimSpace(set.MetadataXML)
	switch {
	case set.MetadataURL != "":
		if netguard.ValidateHTTPSURL(set.MetadataURL, "metadata_url") != nil {
			return SAMLSettings{}, refuseSetting("The address of the metadata must be a whole https address.")
		}
		set.MetadataXML = ""
	case set.MetadataXML == "":
		return SAMLSettings{}, refuseSetting("The provider's metadata is missing, and so is an address to read it from.")
	case len(set.MetadataXML) > maxMetadataBytes:
		return SAMLSettings{}, refuseSetting("The metadata is longer than one provider's can be.")
	}
	return set, nil
}

// checkOIDC says what is wrong with the settings of an OpenID provider. An issuer that serves many organisations is
// refused unless a claim ties the connection to one: anybody could make an organisation there and name any address.
//
// The issuer stays as it was typed, a last slash included. A provider's description and its answers name it byte for
// byte, and some of them end in one.
func checkOIDC(o OIDCSettings) (OIDCSettings, error) {
	o.Issuer, o.ClientID = strings.TrimSpace(o.Issuer), strings.TrimSpace(o.ClientID)
	o.AddressClaim = strings.TrimSpace(o.AddressClaim)
	switch {
	case netguard.ValidateHTTPSURL(o.Issuer, "issuer") != nil || strings.ContainsAny(o.Issuer, "?#"):
		return OIDCSettings{}, refuseSetting("The issuer must be a whole https address, with nothing after its path.")
	case o.ClientID == "" || !onOneLine(o.ClientID):
		return OIDCSettings{}, refuseSetting("The client id is missing, or is more than one line.")
	case !onOneLine(o.AddressClaim):
		return OIDCSettings{}, refuseSetting("The claim that carries the address is more than one line.")
	}
	var err error
	if o.MustMatch, err = checkMustMatch(o.MustMatch); err != nil {
		return OIDCSettings{}, err
	}
	claim, shared := SharedIssuer(o.Issuer)
	if !shared {
		return o, nil
	}
	if claim == "" {
		return OIDCSettings{}, refuseShared("This issuer serves everybody, so it cannot be a company's own sign-in. " +
			"Where the provider gave the company an address of its own, type that one, and else use the SAML of its directory.")
	}
	organisation := o.MustMatch[claim]
	if organisation == "" {
		return OIDCSettings{}, refuseShared("This issuer serves many organisations. Say which one is yours in the claim " + claim + ".")
	}
	if claim != slackOrganisation {
		// Google and Microsoft send theirs in small letters, and an answer is compared byte for byte.
		organisation = strings.ToLower(organisation)
	}
	if claim == microsoftOrganisation {
		if !directoryID.MatchString(organisation) {
			return OIDCSettings{}, refuseSetting("The claim tid must be the id of your directory at Microsoft, 32 letters and digits with four dashes.")
		}
		if organisation == microsoftPrivate {
			return OIDCSettings{}, refuseShared("The claim tid names everybody's private accounts at Microsoft, and no organisation.")
		}
	}
	o.MustMatch[claim] = organisation
	return o, nil
}

// neverToMatch are claims that no connection asks an answer for: they are checked by themselves, or differ for each
// person or each sign-in.
var neverToMatch = []string{"iss", "sub", "aud", "exp", "iat", "nonce", "email"}

// checkMustMatch says what is wrong with the claims an answer must carry, and returns them in a map of its own.
func checkMustMatch(claims map[string]string) (map[string]string, error) {
	if len(claims) > mostToMatch {
		return nil, refuseSetting("At most " + strconv.Itoa(mostToMatch) + " claims can be asked for.")
	}
	tidied := make(map[string]string, len(claims))
	for name, value := range claims {
		name, value = strings.TrimSpace(name), strings.TrimSpace(value)
		if name == "" || value == "" || !onOneLine(name) || !onOneLine(value) {
			return nil, refuseSetting("A claim to match needs a name and a value, each on one line.")
		}
		if slices.Contains(neverToMatch, name) {
			return nil, refuseSetting("The claim " + name + " cannot be asked for: it is checked by itself, or differs for each person.")
		}
		if _, twice := tidied[name]; twice {
			return nil, refuseSetting("A claim to match is there twice.")
		}
		tidied[name] = value
	}
	return tidied, nil
}

// onOneLine says whether a text has no control character, a line break among them.
func onOneLine(text string) bool { return !strings.ContainsFunc(text, unicode.IsControl) }

// refuseSetting is the refusal of a setting that is missing, malformed or contradicts another.
func refuseSetting(say string) error {
	return identity.Refuse(connect.CodeInvalidArgument, refusal.ConnectionInvalid, say)
}

// refuseShared is the refusal of an issuer that serves many organisations while nothing ties the connection to one.
func refuseShared(say string) error {
	return identity.Refuse(connect.CodeInvalidArgument, refusal.ConnectionIssuerShared, say)
}

// sharedIssuers are the hosts of issuers that sign answers for many organisations, each with the claim that tells
// them apart. Google has one issuer for everybody, and says in "hd" which organisation runs an account; Slack says it in
// a claim of its own. Microsoft has one for each organisation, and beside them those of sharedAtMicrosoft. The others
// have one issuer for everybody, and no claim says for which organisation somebody is there. Salesforce has these two
// beside the one of each organisation, and the admins of any organisation there can give their people any address. Zoho
// has one in each of its regions, which atZoho says.
//
// A host that is not here is taken for a company's own.
var sharedIssuers = map[string]string{
	"accounts.google.com":              googleOrganisation,
	"login.microsoftonline.com":        microsoftOrganisation,
	"login.microsoftonline.us":         microsoftOrganisation,
	"login.partner.microsoftonline.cn": microsoftOrganisation,
	"slack.com":                        slackOrganisation,
	"login.salesforce.com":             "",
	"test.salesforce.com":              "",
	"access.line.me":                   "",
	"accounts.zohocloud.ca":            "",
	"api.login.yahoo.com":              "",
	"appleid.apple.com":                "",
	"discord.com":                      "",
	"gitlab.com":                       "",
	"id.twitch.tv":                     "",
	"oauth.id.jumpcloud.com":           "",
	"www.facebook.com":                 "",
	"www.linkedin.com":                 "",
}

// atZoho is how the hosts of Zoho's issuers begin. The region ends them.
const atZoho = "accounts.zoho."

// sharedAtMicrosoft are what stands in the place of a directory's id in Microsoft's shared issuers.
var sharedAtMicrosoft = []string{"common", "organizations", "consumers"}

// microsoftPrivate is the one directory of all private accounts at Microsoft. It is nobody's organisation.
const microsoftPrivate = "9188040d-6c67-4c5b-b112-36a304b66dad"

// directoryID is the id of a directory at Microsoft: a UUID in its usual form, in small letters.
var directoryID = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)

// SharedIssuer says whether an issuer signs answers for many organisations, and by which claim it tells them apart.
// The claim is empty where such an issuer has none: it can be nobody's own sign-in. An issuer that is no address is
// nobody's own either.
func SharedIssuer(issuer string) (claim string, shared bool) {
	_, claim, shared = readIssuer(issuer)
	return claim, shared
}

// readIssuer is SharedIssuer, with the issuer as the address it is. That is nil where it is none.
func readIssuer(issuer string) (at *url.URL, claim string, shared bool) {
	at, err := url.Parse(issuer)
	if err != nil {
		return nil, "", true
	}
	host := strings.TrimSuffix(strings.ToLower(at.Hostname()), ".")
	claim, shared = sharedIssuers[host]
	if claim != microsoftOrganisation {
		return at, claim, shared || strings.HasPrefix(host, atZoho)
	}
	parts, first := pathParts(at)
	switch directory := strings.ToLower(parts[first]); {
	case slices.Contains(sharedAtMicrosoft, directory):
		return at, claim, true
	case directory == microsoftPrivate:
		return at, "", true
	default:
		return at, "", false
	}
}

// pathParts returns the parts of an address's path, and which of them is the first that is not empty. Where all are
// empty it is the last one.
func pathParts(at *url.URL) (parts []string, first int) {
	parts = strings.Split(at.Path, "/")
	first = slices.IndexFunc(parts, func(part string) bool { return part != "" })
	if first < 0 {
		first = len(parts) - 1
	}
	return parts, first
}

// issuerToRead is the issuer whose description is read and whose name an answer must carry. It is the one that was
// typed, but for Microsoft's shared ones: their answers always name the organisation, which tid says.
func issuerToRead(o OIDCSettings) string {
	at, claim, _ := readIssuer(o.Issuer)
	if claim != microsoftOrganisation {
		return o.Issuer
	}
	parts, first := pathParts(at)
	parts[first] = o.MustMatch[microsoftOrganisation]
	at.Path, at.RawPath = strings.Join(parts, "/"), ""
	return at.String()
}

// sameContents says whether a connection already holds what somebody sends, so that the same call sent again changes
// nothing. A secret that is not sent is the same as any.
func sameContents(have opened, in Saving) bool {
	if have.Name != in.Name || have.Protocol != in.Protocol || have.MakesAccounts != in.MakesAccounts ||
		have.TrierUserID != in.TrierUserID || !sameSettings(have.settings, in.Settings) {
		return false
	}
	return in.Secret == "" || subtle.ConstantTimeCompare([]byte(have.secret), []byte(in.Secret)) == 1
}

// provider returns which provider the accounts are of that a connection with these settings names people by. An OpenID
// provider may name one person differently to each client, so the client is part of it.
func (s Settings) provider() (string, error) {
	if s.OIDC != nil {
		return issuerToRead(*s.OIDC) + " " + s.OIDC.ClientID, nil
	}
	p, err := metadataInUse(*s.SAML)
	if err != nil {
		return "", err
	}
	return p.EntityID, nil
}

// sameSettings compares what a company set, and not what the server noted beside it. Metadata that is read from an
// address is the same while the address is: what stands there may change by itself.
func sameSettings(a, b Settings) bool {
	switch {
	case a.OIDC != nil && b.OIDC != nil:
		return a.OIDC.Issuer == b.OIDC.Issuer && a.OIDC.ClientID == b.OIDC.ClientID &&
			cmp.Or(a.OIDC.AddressClaim, "email") == cmp.Or(b.OIDC.AddressClaim, "email") &&
			maps.Equal(a.OIDC.MustMatch, b.OIDC.MustMatch)
	case a.SAML != nil && b.SAML != nil:
		if a.SAML.MetadataURL != "" || b.SAML.MetadataURL != "" {
			return a.SAML.MetadataURL == b.SAML.MetadataURL
		}
		return a.SAML.MetadataXML == b.SAML.MetadataXML
	default:
		return false
	}
}

// secretStays says whether the secret there is may serve the new settings. It may not once the issuer or the client
// is another: the secret would be sent to a server it was never given to.
func secretStays(have, want Settings) bool {
	return have.OIDC != nil && want.OIDC != nil && have.OIDC.ClientID == want.OIDC.ClientID &&
		issuerToRead(*have.OIDC) == issuerToRead(*want.OIDC)
}
