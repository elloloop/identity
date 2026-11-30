package oidcprovider

import "context"

// Store defines the project-scoped persistence contract for the OIDC Identity
// Provider. Implementations are already bound to a single project via
// service.Repository.WithProject(projectID).
type Store interface {
	CreateOidcClient(ctx context.Context, client *Client) error
	GetOidcClient(ctx context.Context, clientID string) (*Client, error)
	ListOidcClients(ctx context.Context) ([]*Client, error)
	UpdateOidcClient(ctx context.Context, client *Client) error
	RevokeOidcClient(ctx context.Context, clientID string, atMs int64) error

	CreateOidcAuthCode(ctx context.Context, code *AuthCode) error
	// ConsumeOidcAuthCode atomically marks consumed_at_ms = nowMs when
	// consumed_at_ms == 0. On replay it returns (existing, ErrCodeAlreadyUsed)
	// so the caller can revoke downstream tokens per RFC 6749 §4.1.2.
	ConsumeOidcAuthCode(ctx context.Context, codeHash string, nowMs int64) (*AuthCode, error)

	GetOidcConsent(ctx context.Context, userID, clientID string) (*Consent, error)
	UpsertOidcConsent(ctx context.Context, consent *Consent) error
	RevokeOidcConsent(ctx context.Context, userID, clientID string) error

	CreateOidcRefreshToken(ctx context.Context, rt *RefreshToken) error
	GetOidcRefreshToken(ctx context.Context, tokenHash string) (*RefreshToken, error)
	RevokeOidcRefreshToken(ctx context.Context, tokenHash string, atMs int64) error
	RevokeOidcTokensByAuthCode(ctx context.Context, codeHash string, atMs int64) error
}
