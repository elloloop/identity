package oidcprovider

import (
	"errors"
	"time"
)

var (
	ErrClientNotFound      = errors.New("oidc client not found")
	ErrClientExists        = errors.New("oidc client already exists")
	ErrClientRevoked       = errors.New("oidc client revoked")
	ErrInvalidRedirectURI  = errors.New("redirect_uri not registered for client")
	ErrInvalidClientSecret = errors.New("invalid client credentials")
	ErrCodeNotFound        = errors.New("authorization code not found")
	ErrCodeExpired         = errors.New("authorization code expired")
	ErrCodeAlreadyUsed     = errors.New("authorization code already consumed")
	ErrInvalidPKCE         = errors.New("invalid PKCE code_verifier")
	ErrConsentNotFound     = errors.New("user consent not found")
	ErrTokenNotFound       = errors.New("refresh token not found")
	ErrTokenRevoked        = errors.New("refresh token revoked")
)

type ClientType string

const (
	ClientTypeConfidential ClientType = "confidential"
	ClientTypePublic       ClientType = "public"
)

type Client struct {
	ClientID         string
	Name             string
	ClientType       ClientType
	ClientSecretHash string
	RedirectURIs     []string
	PostLogoutURIs   []string
	AllowedScopes    []string
	RequirePKCE      bool
	SkipConsent      bool
	CreatedAtMs      int64
	UpdatedAtMs      int64
	RevokedAtMs      int64
}

func (c *Client) IsRevoked() bool {
	return c != nil && c.RevokedAtMs > 0
}

type AuthCode struct {
	CodeHash            string
	ClientID            string
	UserID              string
	RedirectURI         string
	Scopes              []string
	CodeChallenge       string
	CodeChallengeMethod string
	Nonce               string
	ExpiresAtMs         int64
	ConsumedAtMs        int64
	CreatedAtMs         int64
}

type Consent struct {
	UserID      string
	ClientID    string
	Scopes      []string
	GrantedAtMs int64
	UpdatedAtMs int64
}

type RefreshToken struct {
	TokenHash   string
	ClientID    string
	UserID      string
	Scopes      []string
	AuthCode    string
	ExpiresAtMs int64
	RevokedAtMs int64
	CreatedAtMs int64
}

func (rt *RefreshToken) IsExpired(now time.Time) bool {
	return rt == nil || now.UnixMilli() > rt.ExpiresAtMs
}

func (rt *RefreshToken) IsRevoked() bool {
	return rt != nil && rt.RevokedAtMs > 0
}
