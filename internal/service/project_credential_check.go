package service

import (
	"context"
	"crypto/subtle"
	"strings"
)

// Reasons recorded on a refused machine-credential presentation.
const (
	credentialRefusedSecretMismatch = "secret_mismatch"
	credentialRefusedRevoked        = "revoked"
	// credentialRefusedOtherProject is a valid credential presented for a
	// project other than its own.
	credentialRefusedOtherProject = "other_project"
)

// credentialActor is the audit actor of a call a machine credential, not a
// user, made: "credential:" and the credential's id.
func credentialActor(cred *AdminProjectCredential) string {
	return "credential:" + cred.ID
}

// checkProjectCredential resolves a split "<public id>.<secret>" key to its
// credential when that credential is of kind. It returns a nil credential
// when no credential of kind has the public id, and the credential with a
// refusal reason when one exists but the secret is wrong or it is revoked,
// so the caller can audit that refusal under the credential's project. The
// secret is hashed before the read, so an unknown public id costs the same
// as a known one.
func checkProjectCredential(ctx context.Context, store DirectoryCredentialStore, kind, publicID, secret string) (*AdminProjectCredential, string, error) {
	presentedHash := sha256Hex(secret)
	cred, err := store.CredentialByPublicIDInActiveProject(ctx, publicID)
	if err != nil {
		return nil, "", err
	}
	if cred == nil || cred.Kind != kind {
		return nil, "", nil
	}
	switch {
	case subtle.ConstantTimeCompare([]byte(presentedHash), []byte(cred.SecretHash)) != 1:
		return cred, credentialRefusedSecretMismatch, nil
	case cred.Revoked:
		return cred, credentialRefusedRevoked, nil
	}
	return cred, "", nil
}

// VerifyMachineCredential validates a "<public_id>.<secret>" machine credential
// of kind without mutating audit or refusal state, used for trace-join trust
// resolution at request entry.
func VerifyMachineCredential(ctx context.Context, store DirectoryCredentialStore, kind, presentedKey string) (*AdminProjectCredential, bool) {
	if store == nil || presentedKey == "" {
		return nil, false
	}
	publicID, secret, ok := strings.Cut(presentedKey, rawKeySeparator)
	if !ok || publicID == "" || secret == "" {
		return nil, false
	}
	cred, reason, err := checkProjectCredential(ctx, store, kind, publicID, secret)
	if err != nil || cred == nil || reason != "" {
		return nil, false
	}
	return cred, true
}
