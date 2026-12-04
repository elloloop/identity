package service

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/secretcrypto"
	"github.com/elloloop/identity/pkg/sms"
)

// Per-project integration secrets (ADR-0027). A project that brings its own
// delivery channel or provider account keeps the credential for it in its own
// config, written through one pair of RPCs and read back by none:
//
//   - the secret is declared once, in projectSecretDefs, under a stable name
//     such as "phone.whatsapp.access_token". The declaration produces the
//     catalog entry (a secret, set by AdminSetProjectSecret) and the
//     config path the ciphertext lives at, the name followed by "_enc";
//   - AdminSetProjectSecret (the operator) and SetProjectSecret (a console
//     owner or admin) write it; an empty value clears it;
//   - the stored value is sealed with GATEWAY_PROJECT_SECRETS_KEY, bound to
//     the project and the name it was written for, so a ciphertext copied to
//     another project or setting does not open;
//   - every read of a config redacts it (redactConfigSecrets) and a member's
//     settings never carry it; AdminListProjectSecrets and ListProjectSecrets
//     report only whether it is set and when it last was;
//   - delivery code opens it through ProjectSecretVault.Open, which fails
//     closed;
//   - a secret that is sent to a destination stored beside it (an SMTP host,
//     a webhook URL, an endpoint) declares that destination in BoundTo. The
//     destination is sealed with the value and checked when it is opened, and
//     a config write cannot move it while the secret is stored, so changing
//     where a secret goes never sends the old secret there.

// rpcSetProjectSecret is the RPC the catalog names for a secret declared in
// projectSecretDefs.
const rpcSetProjectSecret = "AdminSetProjectSecret"

// projectSecretConfigSuffix follows a secret's name to give its path in
// config_json, as client_secret_enc does for the OAuth client secret.
const projectSecretConfigSuffix = "_enc"

// maxProjectSecretLen bounds a secret's plaintext in bytes. Provider tokens
// run to a few hundred; the cap keeps a stored config small.
const maxProjectSecretLen = 4096

// The names of the secrets a project can hold.
//
// #nosec G101 -- the names of settings that hold a secret, not credentials.
const (
	// ProjectSecretWhatsAppAccessToken is the WhatsApp Business Cloud API
	// token of the project's own sender (phone.whatsapp.phone_number_id).
	ProjectSecretWhatsAppAccessToken = "phone.whatsapp.access_token"
	// ProjectSecretSMTPPassword is the login password of the project's own
	// SMTP server (email_delivery.smtp.username).
	ProjectSecretSMTPPassword = "email_delivery.smtp.password"
	// ProjectSecretSMSTwilioAuthToken is the auth token of the project's own
	// Twilio account (phone.sms.twilio.account_sid).
	ProjectSecretSMSTwilioAuthToken = "phone.sms.twilio.auth_token"
	// ProjectSecretSMSSNSSecretAccessKey is the IAM secret access key of the
	// project's own AWS account (phone.sms.sns.access_key_id).
	ProjectSecretSMSSNSSecretAccessKey = "phone.sms.sns.secret_access_key"
	// ProjectSecretSMSAzureConnectionString is the connection string of the
	// project's own Azure Communication Services resource.
	ProjectSecretSMSAzureConnectionString = "phone.sms.azure.connection_string"
	// ProjectSecretWebCaptchaSecret is the secret key of the project's own
	// CAPTCHA site (assurance.web.site_key), the one that checks a token.
	ProjectSecretWebCaptchaSecret = "assurance.web.secret"
	// ProjectSecretIDVAzureKey is the key of the project's own Azure AI Face
	// resource (idv.azure.endpoint).
	ProjectSecretIDVAzureKey = "idv.azure.key" // #nosec G101 -- the name of a secret, not a credential.
	// ProjectSecretSAMLSigningKey is the project's own SAML signing key and
	// certificate (saml_idp.key_source project).
	ProjectSecretSAMLSigningKey = "saml_idp.signing_key" //nolint:gosec // G101: the name of a secret, not its value
	// ProjectSecretSAMLRetiringCertificate is the certificate of the signing
	// key a rotation replaced, published until its overlap ends.
	ProjectSecretSAMLRetiringCertificate = "saml_idp.retiring_certificate" //nolint:gosec // G101: the name of a secret, not its value
)

// ProjectSecretDef declares one secret a project can hold.
type ProjectSecretDef struct {
	// Name is the secret's stable name, the path of its setting in
	// config_json without the "_enc" the ciphertext's key ends in.
	Name string
	// Description says what the secret is for, as the catalog shows it.
	Description string
	// validate holds a value to the shape its consumer needs; nil asks for
	// nothing beyond the generic bounds. Its errors must never quote the
	// value.
	validate func(value string) error
	// BoundTo are the settings that say where the secret is sent: the
	// destination it was entered for. A secret is sealed with their values
	// and opens only while they are unchanged (ProjectSecretVault.Open); a
	// config write that changes one while the secret is stored and in use is
	// refused (refuseBoundSecretChanges). Declare every setting that picks
	// the host, address or account the secret authenticates to; nil for a
	// secret that goes to one fixed place the project cannot choose.
	BoundTo []SecretBinding
	// usedBy says whether a config uses the secret, that is, would send it
	// to the destination BoundTo names; nil means always. A destination can
	// be edited freely while nothing sends the secret there.
	usedBy func(ProjectConfig) bool
	// generatedBy names the RPC that generates the value, for a secret the
	// server makes and nobody supplies, such as a signing key. Such a secret
	// is refused by AdminSetProjectSecret and SetProjectSecret, whoever asks.
	generatedBy string
}

// SetByRPC is the RPC that sets the secret.
func (d ProjectSecretDef) SetByRPC() string {
	if d.generatedBy != "" {
		return d.generatedBy
	}
	return rpcSetProjectSecret
}

// SecretBinding is one setting a secret is bound to.
type SecretBinding struct {
	// Path is the setting's dotted path in config_json.
	Path string
	// Default is what the setting means when it is unset, so writing the
	// default out is not a change.
	Default string
}

// Section is the top-level section of the project's config the secret
// belongs to: the section a project's owners must be allowed to edit to set it.
func (d ProjectSecretDef) Section() string {
	section, _, _ := strings.Cut(d.Name, settingPathSeparator)
	return section
}

// ConfigPath is the setting's path in config_json, ending in "_enc".
func (d ProjectSecretDef) ConfigPath() string { return d.Name + projectSecretConfigSuffix }

// rpcRotateProjectSAMLKey is the RPC that generates a project's SAML signing
// key.
const rpcRotateProjectSAMLKey = "AdminRotateProjectSAMLKey"

// projectSecretDefs is every secret a project can hold, in the order the
// list RPCs return them.
var projectSecretDefs = []ProjectSecretDef{
	{
		Name: ProjectSecretWhatsAppAccessToken,
		Description: "The WhatsApp Business Cloud API access token the project's phone codes are sent with: a system user's token with the " +
			"whatsapp_business_messaging permission. Write-only, set with AdminSetProjectSecret or, by a project's owners and admins, " +
			"SetProjectSecret, under the name " + ProjectSecretWhatsAppAccessToken + ". Needed once phone.whatsapp.phone_number_id is set.",
		validate: validateNoWhitespace,
	},
	{
		Name: ProjectSecretSMTPPassword,
		Description: "The password the project's own SMTP server logs in with, for email_delivery.smtp.username. Write-only, set with " +
			"AdminSetProjectSecret or, by a project's owners and admins, SetProjectSecret, under the name " + ProjectSecretSMTPPassword + ". " +
			"Needed once email_delivery.smtp.username is set. It is entered after the server it is for and kept for that host, port, TLS mode and " +
			"login name: changing any of them while the password is stored is refused, and the old password never opens for the new one, so clear it, " +
			"change them, and enter it again.",
		validate: validateNoControlCharacters,
		// The password authenticates to one server as one user over one kind of
		// connection: another host, port or security mode, or another login,
		// is another destination, however it is reached.
		BoundTo: []SecretBinding{
			{Path: "email_delivery.smtp.host"},
			{Path: "email_delivery.smtp.port"},
			{Path: "email_delivery.smtp.tls_mode", Default: SMTPTLSModeStartTLS},
			{Path: "email_delivery.smtp.username"},
		},
		usedBy: func(c ProjectConfig) bool { return c.EmailDelivery.source() == IntegrationSourceProject },
	},
	{
		Name: ProjectSecretSMSTwilioAuthToken,
		Description: "The auth token of the project's own Twilio account, which its phone codes are texted with. Write-only, set with " +
			"AdminSetProjectSecret or, by a project's owners and admins, SetProjectSecret, under the name " + ProjectSecretSMSTwilioAuthToken +
			". Needed with phone.sms.source project and phone.sms.provider twilio. It is entered after the account it is for and kept for that " +
			"account SID: changing the SID while the token is stored is refused, and the old token never opens for another account, so clear it, " +
			"change the SID, and enter it again.",
		validate: validateNoWhitespace,
		// The token authenticates as one account; another SID is another
		// account, however it is reached.
		BoundTo: []SecretBinding{{Path: "phone.sms.twilio.account_sid"}},
		usedBy:  func(c ProjectConfig) bool { return c.Phone.SMS.usesProvider(config.SMSProviderTwilio) },
	},
	{
		Name: ProjectSecretSMSSNSSecretAccessKey,
		Description: "The IAM secret access key of the project's own AWS account, which its phone codes are published to SNS with. " +
			"Write-only, set with AdminSetProjectSecret or, by a project's owners and admins, SetProjectSecret, under the name " +
			ProjectSecretSMSSNSSecretAccessKey + ". Needed with phone.sms.source project and phone.sms.provider sns. It is entered after " +
			"the key and region it is for and kept for them: changing the access key id or the region while the secret is stored is refused, and " +
			"the old secret never opens for another, so clear it, change them, and enter it again.",
		validate: validateNoWhitespace,
		// The secret signs requests as one IAM key to one region's endpoint.
		BoundTo: []SecretBinding{{Path: "phone.sms.sns.access_key_id"}, {Path: "phone.sms.sns.region"}},
		usedBy:  func(c ProjectConfig) bool { return c.Phone.SMS.usesProvider(config.SMSProviderSNS) },
	},
	{
		Name: ProjectSecretSMSAzureConnectionString,
		Description: "The connection string of the project's own Azure Communication Services resource, which its phone codes are sent with: " +
			"endpoint=https://NAME" + sms.AzureEndpointHostSuffix + "/;accesskey=KEY. The endpoint must be a host under " +
			sms.AzureEndpointHostSuffix + ". Write-only, set with AdminSetProjectSecret or, by a project's owners and admins, SetProjectSecret, " +
			"under the name " + ProjectSecretSMSAzureConnectionString + ". Needed with phone.sms.source project and phone.sms.provider azure. " +
			"The endpoint and the key are one secret, so the endpoint cannot be moved apart from the key: there is no separate setting to repoint, " +
			"and a different endpoint is a different connection string, entered whole.",
		// Bound to nothing: the destination is inside the secret itself, which
		// the project can only replace, not edit.
		validate: sms.ValidateAzureConnectionString,
	},
	{
		Name: ProjectSecretWebCaptchaSecret,
		Description: "The secret key of the project's own CAPTCHA site (Turnstile or reCAPTCHA v3), which checks the token a browser presents. " +
			"Write-only, set with AdminSetProjectSecret or, by a project's owners and admins, SetProjectSecret, under the name " +
			ProjectSecretWebCaptchaSecret + ". Needed with assurance.web.source project. It is entered after the site it is for and kept for " +
			"that provider and site key: changing either while the secret is stored is refused, and the old secret never opens for another site, " +
			"so clear it, change them, and enter it again.",
		validate: validateNoWhitespace,
		// The secret checks tokens for one site of one provider.
		BoundTo: []SecretBinding{{Path: "assurance.web.provider"}, {Path: "assurance.web.site_key"}},
		usedBy:  func(c ProjectConfig) bool { return c.Assurance.Web.source() == IntegrationSourceProject },
	},
	{
		Name: ProjectSecretIDVAzureKey,
		Description: "The key of the project's own Azure AI Face resource, which its identity verifications are made with. Write-only, set with " +
			"AdminSetProjectSecret or, by a project's owners and admins, SetProjectSecret, under the name " + ProjectSecretIDVAzureKey +
			". Needed once idv.source is project with idv.provider azure. It is entered after the endpoint it is for and kept for that endpoint: " +
			"changing idv.azure.endpoint while the key is stored and idv.source is project is refused, and the key never opens for another " +
			"endpoint, so clear it, change the endpoint, and enter it again.",
		validate: validateNoWhitespace,
		// The key and the people's selfies go to the endpoint, so another
		// endpoint is another destination: a member who could repoint it
		// would receive both.
		BoundTo: []SecretBinding{{Path: "idv.azure.endpoint"}},
		usedBy:  func(c ProjectConfig) bool { return c.IDV.Source == IntegrationSourceProject },
	},
	{
		Name: ProjectSecretSAMLSigningKey,
		Description: "The project's own SAML signing key and certificate, which its assertions are signed with and its metadata publishes. " +
			"Generated by " + rpcRotateProjectSAMLKey + ", never supplied; used when saml_idp.key_source is project.",
		generatedBy: rpcRotateProjectSAMLKey,
	},
	{
		Name: ProjectSecretSAMLRetiringCertificate,
		Description: "The certificate of the SAML signing key the last rotation replaced, which the project's metadata keeps publishing until the " +
			"rotation's overlap ends. Generated by " + rpcRotateProjectSAMLKey + ".",
		generatedBy: rpcRotateProjectSAMLKey,
	},
}

// validateNoWhitespace holds a bearer token to a value with no spaces or line
// breaks, which an Authorization header cannot carry.
func validateNoWhitespace(value string) error {
	if strings.ContainsFunc(value, func(r rune) bool { return r <= ' ' || r == 0x7f }) {
		return errors.New("must have no spaces, line breaks or control characters")
	}
	return nil
}

// validateNoControlCharacters holds a secret that may contain spaces, such as
// a password, to printable text: a line break or control character would
// corrupt the protocol it is sent in.
func validateNoControlCharacters(value string) error {
	if strings.ContainsFunc(value, func(r rune) bool { return r < ' ' || r == 0x7f }) {
		return errors.New("must have no line breaks or control characters")
	}
	return nil
}

// projectSecretDef returns the declaration of the secret called name.
func projectSecretDef(name string) (ProjectSecretDef, error) {
	for _, def := range projectSecretDefs {
		if def.Name == name {
			return def, nil
		}
	}
	return ProjectSecretDef{}, fmt.Errorf("%w: %q is not a project secret", ErrInvalidArgument, name)
}

// checkValue holds a plaintext to the generic bounds and the declaration's
// own shape. An empty value is not checked: it clears the secret.
func (d ProjectSecretDef) checkValue(value string) error {
	if value == "" {
		return nil
	}
	if len(value) > maxProjectSecretLen || !utf8.ValidString(value) {
		return fmt.Errorf("%w: a secret is at most %d bytes of UTF-8", ErrInvalidArgument, maxProjectSecretLen)
	}
	if d.validate != nil {
		if err := d.validate(value); err != nil {
			return fmt.Errorf("%w: %s %s", ErrInvalidArgument, d.Name, err.Error())
		}
	}
	return nil
}

// ErrProjectSecretUnavailable is returned by ProjectSecretVault.Open when a
// secret cannot be used: it is not set, or what is stored does not open under
// this server's key for this project and name. It carries nothing of the
// stored value.
var ErrProjectSecretUnavailable = errors.New("the project's secret is not set or cannot be read")

// ErrProjectSecretSecondFactorRequired refuses a console change to a project's
// secrets, or to where its emailed links point, from a session that was
// opened without a second factor. Mapped to CodeFailedPrecondition.
var ErrProjectSecretSecondFactorRequired = errors.New("second_factor_required: sign in with a second factor to make this change")

// sealedProjectSecret is what a secret's ciphertext holds. The project and
// name bind it to the place it was written for; SetAtMs is the "last set"
// time, which a config write cannot forge because it is inside the seal.
type sealedProjectSecret struct {
	ProjectID string `json:"p"`
	Name      string `json:"n"`
	Value     string `json:"v"`
	SetAtMs   int64  `json:"t"`
	// Binding is the digest of the destination the secret was entered for
	// (ProjectSecretDef.BoundTo); empty for a secret bound to none.
	Binding string `json:"b,omitempty"`
}

// ProjectSecretVault seals and opens per-project secrets with
// GATEWAY_PROJECT_SECRETS_KEY. It needs no store, so the services that only
// read a secret to deliver with it hold one.
type ProjectSecretVault struct {
	key []byte
}

// NewProjectSecretVault returns a vault over key, the decoded
// GATEWAY_PROJECT_SECRETS_KEY. An empty key gives a vault that seals and
// opens nothing (ErrProjectSecretsKeyMissing).
func NewProjectSecretVault(key []byte) *ProjectSecretVault {
	return &ProjectSecretVault{key: key}
}

// HasKey reports whether the vault can seal and open anything: whether
// GATEWAY_PROJECT_SECRETS_KEY is set.
func (v *ProjectSecretVault) HasKey() bool {
	return v != nil && len(v.key) > 0
}

// seal encrypts value for projectID and def, bound to the destination binding
// digests (bindingDigest).
func (v *ProjectSecretVault) seal(projectID string, def ProjectSecretDef, value, binding string, now time.Time) (string, error) {
	if v == nil || len(v.key) == 0 {
		return "", ErrProjectSecretsKeyMissing
	}
	payload, err := json.Marshal(sealedProjectSecret{ProjectID: projectID, Name: def.Name, Value: value, SetAtMs: now.UnixMilli(), Binding: binding})
	if err != nil {
		return "", fmt.Errorf("project secret: %w", err)
	}
	return secretcrypto.Encrypt(string(payload), v.key)
}

// openSealed decrypts ciphertext and checks it was written for projectID and
// def. It is ErrProjectSecretUnavailable for one that is empty, does not
// decrypt, or was written for another project or name. It does not check the
// destination: only a delivery that is about to send needs that (open).
func (v *ProjectSecretVault) openSealed(projectID string, def ProjectSecretDef, ciphertext string) (sealedProjectSecret, error) {
	if ciphertext == "" {
		return sealedProjectSecret{}, ErrProjectSecretUnavailable
	}
	if v == nil || len(v.key) == 0 {
		return sealedProjectSecret{}, ErrProjectSecretsKeyMissing
	}
	plain, err := secretcrypto.Decrypt(ciphertext, v.key)
	if err != nil {
		return sealedProjectSecret{}, ErrProjectSecretUnavailable
	}
	var sealed sealedProjectSecret
	if json.Unmarshal([]byte(plain), &sealed) != nil || sealed.ProjectID != projectID || sealed.Name != def.Name || sealed.Value == "" {
		return sealedProjectSecret{}, ErrProjectSecretUnavailable
	}
	return sealed, nil
}

// open returns the secret ciphertext holds, for a send to the destination
// binding digests: ErrProjectSecretUnavailable when the secret was entered
// for another destination.
func (v *ProjectSecretVault) open(projectID string, def ProjectSecretDef, ciphertext, binding string) (string, error) {
	sealed, err := v.openSealed(projectID, def, ciphertext)
	if err != nil {
		return "", err
	}
	if subtle.ConstantTimeCompare([]byte(sealed.Binding), []byte(binding)) != 1 {
		return "", ErrProjectSecretUnavailable
	}
	return sealed.Value, nil
}

// Open returns the secret a project's config holds as ciphertext, for the
// delivery that needs it. It fails closed: a secret that is not set, or
// cannot be read, is ErrProjectSecretUnavailable, never an empty value and
// never a fallback to another project's or the server's. Whether a project
// with no secret of its own falls back to a server-wide default is the
// caller's decision for the whole unit the secret belongs to (a sender, a
// transport), since a secret means nothing apart from its siblings.
//
// A secret bound to a destination (ProjectSecretDef.BoundTo) opens only for
// the destination it was entered for. section is the project's config section
// the secret belongs to (def.Section(): the value the config holds under that
// key, such as the project's ProjectEmailDeliveryConfig), whose current
// settings are compared with the sealed ones. Whatever repointed the
// destination, a config write that slipped past the write-time check or an edit
// of the stored config, the old secret is never sent there. A secret bound to
// none ignores section.
func (v *ProjectSecretVault) Open(projectID, name, ciphertext string, section any) (string, error) {
	def, err := projectSecretDef(name)
	if err != nil {
		return "", err
	}
	binding, err := def.bindingOfSection(section)
	if err != nil {
		return "", ErrProjectSecretUnavailable
	}
	return v.open(projectID, def, ciphertext, binding)
}

// recordSecretBindingSeparator is in every binding of a record's secret and
// in no secret's name, so neither ciphertext opens as the other.
const recordSecretBindingSeparator = ":"

// recordSecretDestination is the destination a record's secret is sealed to
// (ProjectSecretDef.BoundTo): none. The row it is kept in fixes where it is
// sent, such as a webhook subscription's URL, which no call changes.
const recordSecretDestination = ""

// SealRecordSecret seals a secret kept in a control-plane row of its own,
// such as a webhook subscription's signing secret, rather than in the
// project's config. binding names the row and must contain ":", which no
// declared secret's name does, so a ciphertext sealed for one row opens for
// no other row, setting or project.
func (v *ProjectSecretVault) SealRecordSecret(projectID, binding, value string, now time.Time) (string, error) {
	if !strings.Contains(binding, recordSecretBindingSeparator) {
		return "", fmt.Errorf("project secret: record binding %q has no %q", binding, recordSecretBindingSeparator)
	}
	return v.seal(projectID, ProjectSecretDef{Name: binding}, value, recordSecretDestination, now)
}

// OpenRecordSecret opens what SealRecordSecret sealed for projectID and
// binding. It fails closed as Open does.
func (v *ProjectSecretVault) OpenRecordSecret(projectID, binding, ciphertext string) (string, error) {
	if !strings.Contains(binding, recordSecretBindingSeparator) {
		return "", ErrProjectSecretUnavailable
	}
	return v.open(projectID, ProjectSecretDef{Name: binding}, ciphertext, recordSecretDestination)
}

// ProjectSecretStatus is what a read of a project's secrets shows: that one
// is set and when, never the value.
type ProjectSecretStatus struct {
	Name        string
	Description string
	Set         bool
	// SetAtMs is when the secret was last set, in epoch milliseconds; 0
	// when it is not set.
	SetAtMs int64
}

// ProjectSecrets writes and reports the secrets of a project's config. Both
// the operator's RPCs and the console's use it, so the rule is in one place.
type ProjectSecrets struct {
	store   ProjectSettingsStore
	vault   *ProjectSecretVault
	audit   *audit.Logger
	nowFunc func() time.Time
}

// NewProjectSecrets returns the secret writer over store, the control-plane
// project store. A nil audit logger records nothing.
func NewProjectSecrets(store ProjectSettingsStore, vault *ProjectSecretVault, auditLog *audit.Logger) *ProjectSecrets {
	return &ProjectSecrets{store: store, vault: vault, audit: auditLog, nowFunc: time.Now}
}

// Set stores value as the secret called name in projectID's config, or clears
// it when value is empty, and records project_secret_set or
// project_secret_cleared with the project and the name, never the value. The
// config that results must still pass the rules a config write does, so
// clearing a secret a setting still needs is ErrInvalidArgument. ctx carries
// the actor to record. An unknown project is ErrNotFound. A secret the server
// generates (ProjectSecretDef.generatedBy) is refused: only its own RPC
// writes it.
func (p *ProjectSecrets) Set(ctx context.Context, projectID, name, value string) (ProjectSecretStatus, error) {
	projectID = strings.TrimSpace(projectID)
	if projectID == "" {
		return ProjectSecretStatus{}, fmt.Errorf("%w: missing project_id", ErrInvalidArgument)
	}
	def, err := projectSecretDef(name)
	if err != nil {
		return ProjectSecretStatus{}, err
	}
	if def.generatedBy != "" {
		return ProjectSecretStatus{}, fmt.Errorf("%w: %s is generated, not supplied: %s makes it", ErrInvalidArgument, def.Name, def.generatedBy)
	}
	if err := def.checkValue(value); err != nil {
		return ProjectSecretStatus{}, err
	}
	setAtMs, err := p.write(ctx, projectID, func(string) ([]secretChange, error) {
		return []secretChange{{def: def, value: value}}, nil
	})
	if err != nil {
		return ProjectSecretStatus{}, err
	}
	p.auditChange(ctx, projectID, def, value == "")
	return statusOf(def, value != "", setAtMs), nil
}

// secretChange is one secret a write sets, or clears when value is empty.
type secretChange struct {
	def   ProjectSecretDef
	value string
}

// write stores the secrets build returns for the project's stored config, all
// in one config update, and returns when they were set. The config that
// results must still pass the rules a config write does. build runs again on
// a concurrent config write, with the config that won; it must not have
// effects of its own.
func (p *ProjectSecrets) write(ctx context.Context, projectID string, build func(current string) ([]secretChange, error)) (int64, error) {
	now := p.nowFunc()
	for range maxConfigWriteAttempts {
		current, version, err := p.store.GetProjectConfig(ctx, projectID)
		if err != nil {
			return 0, err
		}
		changes, err := build(current)
		if err != nil {
			return 0, err
		}
		next := current
		for _, change := range changes {
			sealed, err := p.sealFor(projectID, change.def, change.value, current, now)
			if err != nil {
				return 0, err
			}
			if next, err = setConfigSecret(next, change.def, sealed); err != nil {
				return 0, err
			}
		}
		if err := validateProjectConfigJSON(nil, next); err != nil {
			return 0, err
		}
		_, _, err = p.store.UpdateProjectConfig(ctx, projectID, version, next)
		if errors.Is(err, ErrProjectConfigConflict) {
			continue
		}
		if err != nil {
			return 0, err
		}
		return now.UnixMilli(), nil
	}
	return 0, fmt.Errorf("%w: project config write contended after %d attempts", ErrProjectConfigConflict, maxConfigWriteAttempts)
}

// sealFor seals value for the destination current names, or returns "" to
// clear when value is empty. A secret bound to a destination is entered after
// the destination: with a setting it is bound to unset there is nowhere yet
// for it to go, and sealing it anyway would let whoever fills the destination
// in next receive it.
func (p *ProjectSecrets) sealFor(projectID string, def ProjectSecretDef, value, current string, now time.Time) (string, error) {
	if value == "" {
		return "", nil
	}
	root, err := decodeJSONObject(current)
	if err != nil {
		return "", fmt.Errorf("stored project config: %w", err)
	}
	values, err := def.boundValues(root)
	if err != nil {
		return "", err
	}
	for i, binding := range def.BoundTo {
		if values[i] == "" {
			return "", fmt.Errorf("%w: %s is sent to where %s says, which is not set: set it first, then enter the secret",
				ErrInvalidArgument, def.Name, binding.Path)
		}
	}
	return p.vault.seal(projectID, def, value, bindingDigest(values), now)
}

func (p *ProjectSecrets) auditChange(ctx context.Context, projectID string, def ProjectSecretDef, cleared bool) {
	if p.audit == nil {
		return
	}
	event := audit.EventProjectSecretSet
	if cleared {
		event = audit.EventProjectSecretCleared
	}
	p.audit.Log(ctx, event, audit.WithSuccess(true), audit.WithDetails(map[string]any{
		"project_id": projectID,
		"name":       def.Name,
	}))
}

// List reports, for every secret a project can hold, whether projectID has
// set it and when. An unknown project is ErrNotFound.
func (p *ProjectSecrets) List(ctx context.Context, projectID string) ([]ProjectSecretStatus, error) {
	projectID = strings.TrimSpace(projectID)
	if projectID == "" {
		return nil, fmt.Errorf("%w: missing project_id", ErrInvalidArgument)
	}
	current, _, err := p.store.GetProjectConfig(ctx, projectID)
	if err != nil {
		return nil, err
	}
	stored, err := decodeJSONObject(current)
	if err != nil {
		return nil, fmt.Errorf("stored project config: %w", err)
	}
	statuses := make([]ProjectSecretStatus, 0, len(projectSecretDefs))
	for _, def := range projectSecretDefs {
		ciphertext, err := configSecretCiphertext(stored, def)
		if err != nil {
			return nil, err
		}
		if ciphertext == "" {
			statuses = append(statuses, statusOf(def, false, 0))
			continue
		}
		sealed, err := p.vault.openSealed(projectID, def, ciphertext)
		setAtMs := sealed.SetAtMs
		if errors.Is(err, ErrProjectSecretUnavailable) {
			// Stored but unreadable here: lost to this server, which a
			// delivery treats as not set.
			statuses = append(statuses, statusOf(def, false, 0))
			continue
		}
		if err != nil {
			return nil, err
		}
		statuses = append(statuses, statusOf(def, true, setAtMs))
	}
	return statuses, nil
}

func statusOf(def ProjectSecretDef, set bool, setAtMs int64) ProjectSecretStatus {
	if !set {
		setAtMs = 0
	}
	return ProjectSecretStatus{Name: def.Name, Description: def.Description, Set: set, SetAtMs: setAtMs}
}

// setConfigSecret returns configJSON with the ciphertext of def stored at its
// path, creating the objects on the way, or removed when ciphertext is empty.
// Every other key survives untouched, and the key is matched as the config
// parser matches it, without regard to case, so no second spelling is left
// beside the one written.
func setConfigSecret(configJSON string, def ProjectSecretDef, ciphertext string) (string, error) {
	root, err := decodeJSONObject(configJSON)
	if err != nil {
		return "", fmt.Errorf("stored project config: %w", err)
	}
	if err := setAtPath(root, strings.Split(def.ConfigPath(), settingPathSeparator), ciphertext); err != nil {
		return "", err
	}
	return encodeJSONObject(root)
}

func setAtPath(object map[string]json.RawMessage, path []string, value string) error {
	key := path[0]
	if len(path) == 1 {
		deleteFold(object, key)
		if value == "" {
			return nil
		}
		encoded, err := json.Marshal(value)
		if err != nil {
			return err
		}
		object[key] = encoded
		return nil
	}
	// Every spelling of the object is folded into one, the later over the
	// earlier as the parser reads them, so no spelling is left beside the one
	// written.
	child := map[string]json.RawMessage{}
	spellings := foldedKeys(object, key)
	for _, spelled := range spellings {
		existing, ok, err := childObject(object[spelled])
		if err != nil {
			return err
		}
		if !ok && !isJSONNull(object[spelled]) {
			return fmt.Errorf("stored project config: %s is not an object", spelled)
		}
		maps.Copy(child, existing)
		delete(object, spelled)
	}
	if len(spellings) > 0 {
		key = spellings[0]
	}
	if err := setAtPath(child, path[1:], value); err != nil {
		return err
	}
	encoded, err := json.Marshal(child)
	if err != nil {
		return err
	}
	object[key] = encoded
	return nil
}

// lookupConfigSecret finds the value stored at def's path in a decoded
// config.
func lookupConfigSecret(root map[string]json.RawMessage, def ProjectSecretDef) (raw json.RawMessage, found bool, err error) {
	return lookupConfigPath(root, def.ConfigPath())
}

// lookupConfigPath finds the value at a dotted path in a decoded config,
// matching keys as the config parser does, without regard to case. Where the
// config spells a key more than one way it follows every spelling, so a value
// is found wherever the parser would read one; raw is the last the spellings
// reach, in the order foldedKeys lists them. found is true if any spelling
// leads to a value.
func lookupConfigPath(root map[string]json.RawMessage, dotted string) (raw json.RawMessage, found bool, err error) {
	return lookupAcross([]map[string]json.RawMessage{root}, strings.Split(dotted, settingPathSeparator))
}

// lookupAcross is lookupConfigPath over every object the path's earlier
// segments reached.
func lookupAcross(objects []map[string]json.RawMessage, path []string) (raw json.RawMessage, found bool, err error) {
	if len(path) == 1 {
		for _, object := range objects {
			for _, spelled := range foldedKeys(object, path[0]) {
				raw, found = object[spelled], true
			}
		}
		return raw, found, nil
	}
	var children []map[string]json.RawMessage
	for _, object := range objects {
		for _, spelled := range foldedKeys(object, path[0]) {
			child, ok, err := childObject(object[spelled])
			if err != nil {
				return nil, false, fmt.Errorf("project config: %w", err)
			}
			if ok {
				children = append(children, child)
			}
		}
	}
	if len(children) == 0 {
		return nil, false, nil
	}
	return lookupAcross(children, path[1:])
}

// configSecretCiphertext reads the ciphertext of def from a decoded stored
// config; "" when it is not there.
func configSecretCiphertext(root map[string]json.RawMessage, def ProjectSecretDef) (string, error) {
	raw, found, err := lookupConfigSecret(root, def)
	if err != nil || !found {
		return "", err
	}
	var ciphertext string
	if err := json.Unmarshal(raw, &ciphertext); err != nil {
		// A stored value that is not a string is no ciphertext; it reads as
		// not set, and the next set replaces it.
		return "", nil //nolint:nilerr // see above
	}
	return ciphertext, nil
}

// refuseProjectSecretsIn refuses settings, a root-shaped object a whole-config
// or member write carries, that carry a project secret. Nobody reads one back,
// and one is set or cleared only through the secret RPCs, which audit the
// change, so a value here is an attempt to plant or replace a ciphertext.
func refuseProjectSecretsIn(settings map[string]json.RawMessage) error {
	for _, def := range projectSecretDefs {
		_, found, err := lookupConfigSecret(settings, def)
		if err != nil {
			return fmt.Errorf("%w: settings_json: %s", ErrInvalidArgument, err.Error())
		}
		if found {
			return fmt.Errorf("%w: %s is write-only and is set with the project secret RPCs as %q", ErrInvalidArgument, def.ConfigPath(), def.Name)
		}
	}
	return nil
}

// restoreProjectSecrets returns next with every project secret current holds
// that next lacks. A whole-config or member write replaces a section without
// ever having read the secret in it, so it must not remove one, nor take the
// object it sits in away: only the secret RPCs change a secret, and audit it.
func restoreProjectSecrets(current, next string) (string, error) {
	stored, err := decodeJSONObject(current)
	if err != nil {
		return "", fmt.Errorf("stored project config: %w", err)
	}
	root, err := decodeJSONObject(next)
	if err != nil {
		return "", err
	}
	for _, def := range projectSecretDefs {
		ciphertext, err := configSecretCiphertext(stored, def)
		if err != nil {
			return "", err
		}
		path := strings.Split(def.ConfigPath(), settingPathSeparator)
		// Whatever next holds for the secret, in any spelling, is replaced by
		// what is stored: a write never carries one of its own.
		if err := removeAtPath(root, path); err != nil {
			return "", err
		}
		if ciphertext == "" {
			continue
		}
		if err := setAtPath(root, path, ciphertext); err != nil {
			return "", err
		}
	}
	return encodeJSONObject(root)
}

// boundValues reads, from a decoded config, the canonical value of each
// setting def is bound to, in BoundTo's order: the setting's value, or its
// Default when unset, and "" when neither. A missing, null, empty and zero
// value are all unset, so the form a setting is written in is not a change.
func (d ProjectSecretDef) boundValues(root map[string]json.RawMessage) ([]string, error) {
	values := make([]string, len(d.BoundTo))
	for i, binding := range d.BoundTo {
		raw, found, err := lookupConfigPath(root, binding.Path)
		if err != nil {
			return nil, err
		}
		values[i] = canonicalBoundValue(raw, found, binding.Default)
	}
	return values, nil
}

// bindingOfSection is the digest of the destination the config section holds
// (see Open), or "" for a secret bound to none.
func (d ProjectSecretDef) bindingOfSection(section any) (string, error) {
	if len(d.BoundTo) == 0 {
		return "", nil
	}
	encoded, err := json.Marshal(section)
	if err != nil {
		return "", err
	}
	root := map[string]json.RawMessage{d.Section(): encoded}
	values, err := d.boundValues(root)
	if err != nil {
		return "", err
	}
	return bindingDigest(values), nil
}

// canonicalBoundValue is the one text a setting's value takes, whatever it was
// written as.
func canonicalBoundValue(raw json.RawMessage, found bool, fallback string) string {
	if !found {
		return fallback
	}
	var decoded any
	if json.Unmarshal(raw, &decoded) != nil {
		return fallback
	}
	switch v := decoded.(type) {
	case nil:
		return fallback
	case string:
		if v == "" {
			return fallback
		}
		return v
	case float64:
		if v == 0 {
			return fallback
		}
	case bool:
		if !v {
			return fallback
		}
	}
	encoded, err := json.Marshal(decoded)
	if err != nil {
		return fallback
	}
	return string(encoded)
}

// bindingDigest is the digest a secret is sealed with: the values, each
// length-prefixed so no two destinations share one.
func bindingDigest(values []string) string {
	if len(values) == 0 {
		return ""
	}
	var framed strings.Builder
	for _, v := range values {
		framed.WriteString(strconv.Itoa(len(v)) + ":" + v + ";")
	}
	sum := sha256.Sum256([]byte(framed.String()))
	return hex.EncodeToString(sum[:])
}

// refuseBoundSecretChanges refuses a config write that moves where a stored
// secret is sent while the result would still send it there: a bound setting
// differs between current and next, the secret is stored in current, and next
// uses it. The secret was entered for the old destination and cannot follow,
// so the owner enters it again for the new one: clear it, or switch the
// integration off, move the destination, and set the secret. Open enforces the
// same at send time; this is the early, plain answer. Writes cannot carry a
// secret of their own (refuseProjectSecretsIn), so this is the only way they
// can change a destination.
func refuseBoundSecretChanges(current, next string) error {
	before, err := decodeJSONObject(current)
	if err != nil {
		return fmt.Errorf("stored project config: %w", err)
	}
	after, err := decodeJSONObject(next)
	if err != nil {
		return err
	}
	var parsed *ProjectConfig
	for _, def := range projectSecretDefs {
		if len(def.BoundTo) == 0 {
			continue
		}
		stored, err := configSecretCiphertext(before, def)
		if err != nil {
			return err
		}
		if stored == "" {
			continue
		}
		was, err := def.boundValues(before)
		if err != nil {
			return err
		}
		now, err := def.boundValues(after)
		if err != nil {
			return err
		}
		if slices.Equal(was, now) {
			continue
		}
		if def.usedBy != nil {
			if parsed == nil {
				cfg, err := parseStoredConfig(next)
				if err != nil {
					return err
				}
				parsed = &cfg
			}
			if !def.usedBy(*parsed) {
				continue
			}
		}
		return fmt.Errorf("%w: %s is stored for the destination %s name, so they cannot change while it is in use: "+
			"clear the secret (or switch the integration off), change them, and enter the secret again",
			ErrInvalidArgument, def.Name, boundPaths(def))
	}
	return nil
}

// boundPaths lists def's bound settings for an error.
func boundPaths(def ProjectSecretDef) string {
	paths := make([]string, len(def.BoundTo))
	for i, b := range def.BoundTo {
		paths[i] = b.Path
	}
	return strings.Join(paths, ", ")
}
