package oauth

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

type oidcDiscoveryDocument struct {
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	Issuer                string `json:"issuer"`
	TokenEndpoint         string `json:"token_endpoint"`
	UserinfoEndpoint      string `json:"userinfo_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
}

type oidcUserInfo struct {
	Sub               string `json:"sub"`
	Email             string `json:"email"`
	EmailVerified     *bool  `json:"email_verified"`
	Name              string `json:"name"`
	Picture           string `json:"picture"`
	PreferredUsername string `json:"preferred_username"`
}

// fill puts what the user info says where the ID token said nothing. An address comes with the flag beside it here: the
// flag of the token was about another, or about none.
func (u *oidcUserInfo) fill(id *Identity) {
	if email := normalEmail(u.Email); id.Email == "" && email != "" {
		id.Email, id.EmailVerified = email, u.EmailVerified != nil && *u.EmailVerified
	}
	if id.Name == "" {
		id.Name = strings.TrimSpace(u.Name)
	}
	if id.Name == "" {
		id.Name = strings.TrimSpace(u.PreferredUsername)
	}
	if id.AvatarURL == "" {
		id.AvatarURL = strings.TrimSpace(u.Picture)
	}
}

// errNoDescription is a provider's description that cannot be read or lacks what every sign-in needs. It is of the
// provider and not of the person who signs in, so it is ErrUnreachable too.
var errNoDescription = fmt.Errorf("%w: %w", ErrCodeExchangeFailed, ErrUnreachable)

// fetchOIDCDiscovery reads a provider's description of itself. Every failure is errNoDescription.
func fetchOIDCDiscovery(ctx context.Context, client *http.Client, discoveryURL string) (*oidcDiscoveryDocument, error) {
	if strings.TrimSpace(discoveryURL) == "" {
		return nil, fmt.Errorf("%w: discovery endpoint is required", errNoDescription)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, discoveryURL, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: build discovery request: %w", errNoDescription, err)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errNoDescription, err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("%w: read discovery body: %w", errNoDescription, err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: discovery HTTP %d", errNoDescription, resp.StatusCode)
	}

	var doc oidcDiscoveryDocument
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("%w: parse discovery document: %w", errNoDescription, err)
	}
	if strings.TrimSpace(doc.TokenEndpoint) == "" {
		return nil, fmt.Errorf("%w: discovery document missing token_endpoint", errNoDescription)
	}
	if strings.TrimSpace(doc.JWKSURI) == "" {
		return nil, fmt.Errorf("%w: discovery document missing jwks_uri", errNoDescription)
	}
	return &doc, nil
}

func fetchOIDCUserInfo(ctx context.Context, client *http.Client, userinfoURL, accessToken string) (*oidcUserInfo, error) {
	if strings.TrimSpace(userinfoURL) == "" || strings.TrimSpace(accessToken) == "" {
		return nil, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, userinfoURL, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: build userinfo request: %w", ErrIdentityVerification, err)
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrIdentityVerification, err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("%w: read userinfo body: %w", ErrIdentityVerification, err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: userinfo HTTP %d", ErrIdentityVerification, resp.StatusCode)
	}

	var info oidcUserInfo
	if err := json.Unmarshal(body, &info); err != nil {
		return nil, fmt.Errorf("%w: parse userinfo: %w", ErrIdentityVerification, err)
	}
	return &info, nil
}
