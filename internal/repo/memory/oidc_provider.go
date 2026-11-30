package memory

import (
	"context"
	"slices"
	"sort"

	"github.com/elloloop/identity/pkg/oidcprovider"
)

var _ oidcprovider.Store = (*Repo)(nil)

func cloneOidcClient(c *oidcprovider.Client) *oidcprovider.Client {
	cp := *c
	cp.RedirectURIs = slices.Clone(c.RedirectURIs)
	cp.PostLogoutURIs = slices.Clone(c.PostLogoutURIs)
	cp.AllowedScopes = slices.Clone(c.AllowedScopes)
	return &cp
}

func cloneOidcAuthCode(c *oidcprovider.AuthCode) *oidcprovider.AuthCode {
	cp := *c
	cp.Scopes = slices.Clone(c.Scopes)
	return &cp
}

func cloneOidcConsent(c *oidcprovider.Consent) *oidcprovider.Consent {
	cp := *c
	cp.Scopes = slices.Clone(c.Scopes)
	return &cp
}

func cloneOidcRefreshToken(rt *oidcprovider.RefreshToken) *oidcprovider.RefreshToken {
	cp := *rt
	cp.Scopes = slices.Clone(rt.Scopes)
	return &cp
}

func (r *Repo) ensureOidcMaps() {
	if r.oidcClients == nil {
		r.oidcClients = make(map[string]*oidcprovider.Client)
		r.oidcAuthCodes = make(map[string]*oidcprovider.AuthCode)
		r.oidcConsents = make(map[[2]string]*oidcprovider.Consent)
		r.oidcRefreshTokens = make(map[string]*oidcprovider.RefreshToken)
	}
}

func (r *Repo) CreateOidcClient(_ context.Context, client *oidcprovider.Client) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ensureOidcMaps()
	if _, exists := r.oidcClients[client.ClientID]; exists {
		return oidcprovider.ErrClientExists
	}
	r.oidcClients[client.ClientID] = cloneOidcClient(client)
	return nil
}

func (r *Repo) GetOidcClient(_ context.Context, clientID string) (*oidcprovider.Client, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ensureOidcMaps()
	c, ok := r.oidcClients[clientID]
	if !ok {
		return nil, oidcprovider.ErrClientNotFound
	}
	return cloneOidcClient(c), nil
}

func (r *Repo) ListOidcClients(_ context.Context) ([]*oidcprovider.Client, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ensureOidcMaps()
	out := make([]*oidcprovider.Client, 0, len(r.oidcClients))
	for _, c := range r.oidcClients {
		out = append(out, cloneOidcClient(c))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ClientID < out[j].ClientID })
	return out, nil
}

func (r *Repo) UpdateOidcClient(_ context.Context, client *oidcprovider.Client) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ensureOidcMaps()
	if _, exists := r.oidcClients[client.ClientID]; !exists {
		return oidcprovider.ErrClientNotFound
	}
	r.oidcClients[client.ClientID] = cloneOidcClient(client)
	return nil
}

func (r *Repo) RevokeOidcClient(_ context.Context, clientID string, atMs int64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ensureOidcMaps()
	c, exists := r.oidcClients[clientID]
	if !exists {
		return oidcprovider.ErrClientNotFound
	}
	c.RevokedAtMs = atMs
	c.UpdatedAtMs = atMs
	return nil
}

func (r *Repo) CreateOidcAuthCode(_ context.Context, code *oidcprovider.AuthCode) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ensureOidcMaps()
	r.oidcAuthCodes[code.CodeHash] = cloneOidcAuthCode(code)
	return nil
}

func (r *Repo) ConsumeOidcAuthCode(_ context.Context, codeHash string, nowMs int64) (*oidcprovider.AuthCode, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ensureOidcMaps()
	c, ok := r.oidcAuthCodes[codeHash]
	if !ok {
		return nil, oidcprovider.ErrCodeNotFound
	}
	if c.ConsumedAtMs > 0 {
		return cloneOidcAuthCode(c), oidcprovider.ErrCodeAlreadyUsed
	}
	if nowMs > c.ExpiresAtMs {
		return nil, oidcprovider.ErrCodeExpired
	}
	c.ConsumedAtMs = nowMs
	return cloneOidcAuthCode(c), nil
}

func (r *Repo) GetOidcConsent(_ context.Context, userID, clientID string) (*oidcprovider.Consent, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ensureOidcMaps()
	c, ok := r.oidcConsents[[2]string{userID, clientID}]
	if !ok {
		return nil, oidcprovider.ErrConsentNotFound
	}
	return cloneOidcConsent(c), nil
}

func (r *Repo) UpsertOidcConsent(_ context.Context, consent *oidcprovider.Consent) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ensureOidcMaps()
	r.oidcConsents[[2]string{consent.UserID, consent.ClientID}] = cloneOidcConsent(consent)
	return nil
}

func (r *Repo) RevokeOidcConsent(_ context.Context, userID, clientID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ensureOidcMaps()
	delete(r.oidcConsents, [2]string{userID, clientID})
	return nil
}

func (r *Repo) CreateOidcRefreshToken(_ context.Context, rt *oidcprovider.RefreshToken) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ensureOidcMaps()
	r.oidcRefreshTokens[rt.TokenHash] = cloneOidcRefreshToken(rt)
	return nil
}

func (r *Repo) GetOidcRefreshToken(_ context.Context, tokenHash string) (*oidcprovider.RefreshToken, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ensureOidcMaps()
	rt, ok := r.oidcRefreshTokens[tokenHash]
	if !ok {
		return nil, oidcprovider.ErrTokenNotFound
	}
	return cloneOidcRefreshToken(rt), nil
}

func (r *Repo) RevokeOidcRefreshToken(_ context.Context, tokenHash string, atMs int64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ensureOidcMaps()
	rt, ok := r.oidcRefreshTokens[tokenHash]
	if !ok {
		return oidcprovider.ErrTokenNotFound
	}
	rt.RevokedAtMs = atMs
	return nil
}

func (r *Repo) RevokeOidcTokensByAuthCode(_ context.Context, codeHash string, atMs int64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ensureOidcMaps()
	for _, rt := range r.oidcRefreshTokens {
		if rt.AuthCode == codeHash && rt.RevokedAtMs == 0 {
			rt.RevokedAtMs = atMs
		}
	}
	return nil
}
