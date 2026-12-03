package passkeys

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	"github.com/go-webauthn/webauthn/webauthn"
)

// defaultCredParams is the set of cryptographic algorithms we accept during
// registration. ES256 (ECDSA-P256) is the WebAuthn baseline and is supported
// by every authenticator; RS256 covers older Windows Hello / TPM implementations.
var defaultCredParams = []protocol.CredentialParameter{
	{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgES256},
	{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgRS256},
}

// Config for the WebAuthn relying party.
type Config struct {
	RPID   string // e.g. "localhost" or "acme.example"
	RPName string // e.g. "Acme"
	Origin string // e.g. "https://acme.example" or "http://localhost:9002"
	// AdditionalOrigins are further origins a ceremony may run on.
	AdditionalOrigins []string
}

// RegistrationResult holds the verified credential data after a successful
// registration ceremony. All fields are in their storage-friendly encoding.
type RegistrationResult struct {
	CredentialID   string // base64url (unpadded)
	PublicKey      string // base64 (standard, with padding)
	SignCount      uint32
	AAGUID         string
	Transports     string // comma-separated
	BackupEligible bool   // WebAuthn BE flag — persist + replay at login
	BackupState    bool   // WebAuthn BS flag — persist + replay at login
}

// WebAuthnService wraps go-webauthn for registration and authentication
// ceremonies. It is safe for concurrent use.
type WebAuthnService struct {
	wa *webauthn.WebAuthn
}

// NewWebAuthnService creates a WebAuthnService from the given Config.
// Returns an error if the configuration is invalid.
func NewWebAuthnService(cfg Config) (*WebAuthnService, error) {
	if cfg.RPID == "" {
		return nil, errors.New("passkeys: RPID is required")
	}
	if cfg.Origin == "" {
		return nil, errors.New("passkeys: Origin is required")
	}

	wconfig := &webauthn.Config{
		RPID:          cfg.RPID,
		RPDisplayName: cfg.RPName,
		RPOrigins:     append([]string{cfg.Origin}, cfg.AdditionalOrigins...),
	}

	wa, err := webauthn.New(wconfig)
	if err != nil {
		return nil, fmt.Errorf("passkeys: creating webauthn instance: %w", err)
	}

	return &WebAuthnService{wa: wa}, nil
}

// b64urlEncode encodes bytes to unpadded base64url.
func b64urlEncode(data []byte) string {
	return base64.RawURLEncoding.EncodeToString(data)
}

// b64urlDecode decodes a base64url string (with or without padding).
func b64urlDecode(s string) ([]byte, error) {
	// Strip any padding the caller may have included.
	s = strings.TrimRight(s, "=")
	return base64.RawURLEncoding.DecodeString(s)
}

// BeginRegistration generates PublicKeyCredentialCreationOptions for
// navigator.credentials.create().
//
// existingCredIDs contains base64url credential IDs to exclude (the user's
// already-registered devices).
//
// Returns optionsJSON (the serialized options to send to the frontend) and
// challenge (base64url for server-side storage).
func (s *WebAuthnService) BeginRegistration(
	userID, userEmail, userDisplayName string,
	existingCredIDs []string,
) (optionsJSON string, challenge string, err error) {
	displayName := userDisplayName
	if displayName == "" {
		displayName = userEmail
	}

	// Build exclude list from existing credential IDs.
	excludeCreds := make([]protocol.CredentialDescriptor, 0, len(existingCredIDs))
	for _, cidB64 := range existingCredIDs {
		raw, decErr := b64urlDecode(cidB64)
		if decErr != nil {
			return "", "", fmt.Errorf("passkeys: decoding existing credential ID %q: %w", cidB64, decErr)
		}
		excludeCreds = append(excludeCreds, protocol.CredentialDescriptor{
			Type:         protocol.PublicKeyCredentialType,
			CredentialID: raw,
		})
	}

	user := &WebAuthnUser{
		ID:          []byte(userID),
		Name:        userEmail,
		DisplayName: displayName,
		Credentials: nil,
	}

	opts := []webauthn.RegistrationOption{
		webauthn.WithExclusions(excludeCreds),
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementPreferred,
			UserVerification: protocol.VerificationPreferred,
		}),
		webauthn.WithCredentialParameters(defaultCredParams),
	}

	creation, session, createErr := s.wa.BeginRegistration(user, opts...)
	if createErr != nil {
		return "", "", fmt.Errorf("passkeys: begin registration: %w", createErr)
	}

	jsonBytes, marshalErr := json.Marshal(creation)
	if marshalErr != nil {
		return "", "", fmt.Errorf("passkeys: marshalling creation options: %w", marshalErr)
	}

	// session.Challenge is already a base64url-encoded string.
	return string(jsonBytes), session.Challenge, nil
}

// CompleteRegistration verifies the attestation response from the browser
// after navigator.credentials.create() completes.
//
// credentialJSON is the JSON-serialized credential from the browser.
// expectedChallenge is the base64url challenge stored server-side during
// BeginRegistration.
//
// Returns a RegistrationResult with the verified credential data.
func (s *WebAuthnService) CompleteRegistration(
	credentialJSON string,
	expectedChallenge string,
) (result *RegistrationResult, err error) {
	// Parse the credential JSON into a parsed response.
	parsedResponse, parseErr := protocol.ParseCredentialCreationResponseBody(
		strings.NewReader(credentialJSON),
	)
	if parseErr != nil {
		return nil, fmt.Errorf("passkeys: parsing credential creation response: %w", parseErr)
	}

	// We need a user object — the library only uses it to set credential
	// ownership, not for challenge verification.
	user := &WebAuthnUser{
		ID:   []byte("registration-user"),
		Name: "registration-user",
	}

	// Build a synthetic session with the expected challenge so we can use
	// the library's verification. Challenge is already base64url-encoded.
	// UserID must match user.WebAuthnID() — go-webauthn checks this.
	// CredParams gates which COSE algorithms we accept on the credential's
	// public key during attestation verification.
	session := webauthn.SessionData{
		Challenge:  expectedChallenge,
		UserID:     user.ID,
		CredParams: defaultCredParams,
	}

	credential, verifyErr := s.wa.CreateCredential(user, session, parsedResponse)
	if verifyErr != nil {
		return nil, fmt.Errorf("passkeys: verifying registration: %w", verifyErr)
	}

	// Extract transports from the raw JSON (the library may not surface them
	// on the credential object reliably).
	var rawCred struct {
		Response struct {
			Transports []string `json:"transports"`
		} `json:"response"`
	}
	_ = json.Unmarshal([]byte(credentialJSON), &rawCred)
	transportsStr := strings.Join(rawCred.Response.Transports, ",")

	aaguid := ""
	if credential.Authenticator.AAGUID != nil {
		a := credential.Authenticator.AAGUID
		if len(a) == 16 {
			aaguid = fmt.Sprintf(
				"%x-%x-%x-%x-%x",
				a[0:4], a[4:6], a[6:8], a[8:10], a[10:16],
			)
		} else {
			aaguid = hex.EncodeToString(a)
		}
	}

	return &RegistrationResult{
		CredentialID:   b64urlEncode(credential.ID),
		PublicKey:      base64.StdEncoding.EncodeToString(credential.PublicKey),
		SignCount:      credential.Authenticator.SignCount,
		AAGUID:         aaguid,
		Transports:     transportsStr,
		BackupEligible: credential.Flags.BackupEligible,
		BackupState:    credential.Flags.BackupState,
	}, nil
}

// BeginAuthentication generates PublicKeyCredentialRequestOptions for
// navigator.credentials.get().
//
// allowedCredIDs contains base64url credential IDs the user has registered.
// If empty, the authenticator may use any discoverable (resident) credential
// — i.e. the usernameless flow.
//
// Returns optionsJSON and challenge (base64url).
func (s *WebAuthnService) BeginAuthentication(
	allowedCredIDs []string,
) (optionsJSON string, challenge string, err error) {
	return s.beginAuthentication(allowedCredIDs, protocol.VerificationPreferred)
}

func (s *WebAuthnService) BeginUserVerifiedAuthentication(allowedCredIDs []string) (string, string, error) {
	return s.beginAuthentication(allowedCredIDs, protocol.VerificationRequired)
}

func (s *WebAuthnService) beginAuthentication(allowedCredIDs []string, verification protocol.UserVerificationRequirement) (string, string, error) {
	opts := []webauthn.LoginOption{
		webauthn.WithUserVerification(verification),
	}

	var (
		assertion *protocol.CredentialAssertion
		session   *webauthn.SessionData
		loginErr  error
	)

	if len(allowedCredIDs) == 0 {
		// Discoverable credentials — no allowCredentials list (usernameless flow).
		assertion, session, loginErr = s.wa.BeginDiscoverableLogin(opts...)
	} else {
		// Build allow list and a user carrying those credentials.
		user := &WebAuthnUser{
			ID:   []byte("auth-user"),
			Name: "auth-user",
		}
		creds := make([]webauthn.Credential, 0, len(allowedCredIDs))
		for _, cidB64 := range allowedCredIDs {
			raw, decErr := b64urlDecode(cidB64)
			if decErr != nil {
				return "", "", fmt.Errorf("passkeys: decoding allowed credential ID %q: %w", cidB64, decErr)
			}
			creds = append(creds, webauthn.Credential{
				ID: raw,
			})
		}
		user.Credentials = creds

		assertion, session, loginErr = s.wa.BeginLogin(user, opts...)
	}

	if loginErr != nil {
		return "", "", fmt.Errorf("passkeys: begin authentication: %w", loginErr)
	}

	jsonBytes, marshalErr := json.Marshal(assertion)
	if marshalErr != nil {
		return "", "", fmt.Errorf("passkeys: marshalling request options: %w", marshalErr)
	}

	// session.Challenge is already a base64url-encoded string.
	return string(jsonBytes), session.Challenge, nil
}

// CompleteAuthentication verifies the assertion response from
// navigator.credentials.get().
//
// It validates the signature against the stored public key and checks the
// sign count for cloned authenticator detection.
//
// Returns the new sign count on success.
func (s *WebAuthnService) CompleteAuthentication(
	credentialJSON string,
	expectedChallenge string,
	storedPublicKeyB64 string,
	storedSignCount uint32,
	storedCredentialID string,
	userID string,
	backupEligible bool,
	backupState bool,
) (newSignCount uint32, err error) {
	counter, _, err := s.completeAuthentication(credentialJSON, expectedChallenge, storedPublicKeyB64, storedSignCount, storedCredentialID, userID, backupEligible, backupState, false)
	return counter, err
}

// CompleteAuthenticationWithUserVerification also returns the verified UV
// flag, so callers distinguish ordinary sign-in from credential enrollment.
func (s *WebAuthnService) CompleteAuthenticationWithUserVerification(credentialJSON, expectedChallenge, storedPublicKeyB64 string, storedSignCount uint32, storedCredentialID, userID string, backupEligible, backupState bool) (uint32, bool, error) {
	return s.completeAuthentication(credentialJSON, expectedChallenge, storedPublicKeyB64, storedSignCount, storedCredentialID, userID, backupEligible, backupState, false)
}

func (s *WebAuthnService) CompleteUserVerifiedAuthentication(credentialJSON, expectedChallenge, storedPublicKeyB64 string, storedSignCount uint32, storedCredentialID, userID string, backupEligible, backupState bool) (uint32, error) {
	counter, _, err := s.completeAuthentication(credentialJSON, expectedChallenge, storedPublicKeyB64, storedSignCount, storedCredentialID, userID, backupEligible, backupState, true)
	return counter, err
}

func (s *WebAuthnService) completeAuthentication(credentialJSON, expectedChallenge, storedPublicKeyB64 string, storedSignCount uint32, storedCredentialID, userID string, backupEligible, backupState, requireVerification bool) (uint32, bool, error) {
	credIDBytes, decErr := b64urlDecode(storedCredentialID)
	if decErr != nil {
		return 0, false, fmt.Errorf("passkeys: decoding stored credential ID: %w", decErr)
	}

	pubKeyBytes, decErr := base64.StdEncoding.DecodeString(storedPublicKeyB64)
	if decErr != nil {
		return 0, false, fmt.Errorf("passkeys: decoding stored public key: %w", decErr)
	}

	parsedResponse, parseErr := protocol.ParseCredentialRequestResponseBody(
		strings.NewReader(credentialJSON),
	)
	if parseErr != nil {
		return 0, false, fmt.Errorf("passkeys: parsing credential request response: %w", parseErr)
	}

	// Build a user with the stored credential so the library can verify. The ID
	// MUST be the real user ID (the same value used as user.id in
	// BeginRegistration): the authenticator stored it as the credential's user
	// handle at registration and returns it in the assertion, and the library
	// rejects the login unless the assertion's user handle equals WebAuthnID().
	user := &WebAuthnUser{
		ID:   []byte(userID),
		Name: userID,
		Credentials: []webauthn.Credential{
			{
				ID:        credIDBytes,
				PublicKey: pubKeyBytes,
				// Replay the backup flags captured at registration; the library
				// rejects assertions whose flags are inconsistent with these.
				Flags: webauthn.CredentialFlags{
					BackupEligible: backupEligible,
					BackupState:    backupState,
				},
				Authenticator: webauthn.Authenticator{
					SignCount: storedSignCount,
				},
			},
		},
	}

	// Challenge is already base64url-encoded. UserID must match user.WebAuthnID()
	// for the library's user-handle verification path.
	session := webauthn.SessionData{
		Challenge: expectedChallenge,
		UserID:    user.ID,
	}
	if requireVerification {
		session.UserVerification = protocol.VerificationRequired
	}

	credential, loginErr := s.wa.ValidateLogin(user, session, parsedResponse)
	if loginErr != nil {
		return 0, false, fmt.Errorf("passkeys: verifying authentication: %w", loginErr)
	}
	if credential.Authenticator.CloneWarning {
		return 0, false, errors.New("passkeys: authenticator counter regression detected")
	}

	// credential.Flags.UserVerified is a latched record property, not a statement
	// about this ceremony, so the assertion's own UV flag is what we report.
	return credential.Authenticator.SignCount, parsedResponse.Response.AuthenticatorData.Flags.HasUserVerified(), nil
}

// ExtractCredentialID extracts the credential ID from a raw credential JSON
// response (from navigator.credentials.get() or .create()). The returned
// value is base64url-encoded without padding.
func ExtractCredentialID(credentialJSON string) (string, error) {
	var cred struct {
		ID    string `json:"id"`
		RawID string `json:"rawId"`
	}

	if err := json.Unmarshal([]byte(credentialJSON), &cred); err != nil {
		return "", fmt.Errorf("passkeys: parsing credential JSON: %w", err)
	}

	raw := cred.ID
	if raw == "" {
		raw = cred.RawID
	}
	if raw == "" {
		return "", errors.New("passkeys: credential JSON missing 'id' and 'rawId'")
	}

	// Normalize — strip padding if the caller included it.
	return strings.TrimRight(raw, "="), nil
}
