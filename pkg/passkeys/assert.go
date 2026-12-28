package passkeys

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

// ErrCopied is an answer whose counter did not move on since the last one, which is how a copy of a passkey shows.
var ErrCopied = errors.New("passkeys: authenticator counter regression detected")

// Kept is a passkey as it was kept when it was made, and as its last answer left it.
type Kept struct {
	CredentialID   string
	PublicKey      string
	UserID         string
	SignCount      uint32
	BackupEligible bool
	BackupState    bool
}

// Asserted is what an answer that holds said. Verified says that the device checked who held it. SignCount and
// BackupState are to be kept for the next answer.
type Asserted struct {
	SignCount   uint32
	BackupState bool
	Verified    bool
}

// Assert verifies the answer of a passkey to a challenge: the signature by the kept key, the challenge, the site, the
// account, and that the counter moved on. verified asks that the device checked who held it.
func (s *WebAuthnService) Assert(credentialJSON, challenge string, k Kept, verified bool) (Asserted, error) {
	id, err := b64urlDecode(k.CredentialID)
	if err != nil {
		return Asserted{}, fmt.Errorf("passkeys: decoding stored credential ID: %w", err)
	}
	key, err := base64.StdEncoding.DecodeString(k.PublicKey)
	if err != nil {
		return Asserted{}, fmt.Errorf("passkeys: decoding stored public key: %w", err)
	}
	answer, err := protocol.ParseCredentialRequestResponseBody(strings.NewReader(credentialJSON))
	if err != nil {
		return Asserted{}, fmt.Errorf("passkeys: parsing credential request response: %w", err)
	}

	// The ID must be the account's own, as it was user.id when the passkey was made: the device kept it as the user
	// handle and sends it back, and the library refuses an answer whose handle is not WebAuthnID().
	user := &WebAuthnUser{
		ID:   []byte(k.UserID),
		Name: k.UserID,
		Credentials: []webauthn.Credential{{
			ID:        id,
			PublicKey: key,
			// The backup flags as they were kept: the library refuses an answer that does not agree with them.
			Flags:         webauthn.CredentialFlags{BackupEligible: k.BackupEligible, BackupState: k.BackupState},
			Authenticator: webauthn.Authenticator{SignCount: k.SignCount},
		}},
	}
	session := webauthn.SessionData{Challenge: challenge, UserID: user.ID}
	if verified {
		session.UserVerification = protocol.VerificationRequired
	}

	credential, err := s.wa.ValidateLogin(user, session, answer)
	if err != nil {
		return Asserted{}, fmt.Errorf("passkeys: verifying authentication: %w", err)
	}
	if credential.Authenticator.CloneWarning {
		return Asserted{}, ErrCopied
	}
	return Asserted{
		SignCount:   credential.Authenticator.SignCount,
		BackupState: credential.Flags.BackupState,
		// The library's own UserVerified says whether the holder was ever checked, so this is read from the answer.
		Verified: answer.Response.AuthenticatorData.Flags.HasUserVerified(),
	}, nil
}
