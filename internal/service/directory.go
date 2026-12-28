package service

import (
	"context"
)

// DirectoryCredentialStore is the read side of the control-plane credential
// registry the directory lookup authenticates against. The postgres
// ProjectStore satisfies it.
type DirectoryCredentialStore interface {
	// CredentialByPublicIDInActiveProject returns the credential whose public
	// id is publicID — revoked or not, with Revoked set accordingly — when
	// its project is ACTIVE. It returns (nil, nil) when no credential has
	// that public id or its project is suspended; only an infrastructure
	// failure is an error.
	CredentialByPublicIDInActiveProject(ctx context.Context, publicID string) (*AdminProjectCredential, error)
}
