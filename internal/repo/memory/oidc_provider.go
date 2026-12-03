package memory

import (
	"context"
	"errors"
	"sort"

	"github.com/elloloop/identity/internal/service"
)

var _ service.OIDCProviderRepository = (*Repo)(nil)

func (r *Repo) CreateOIDCClient(_ context.Context, client *service.OIDCClient) error {
	if err := service.ValidateNewOIDCClient(client); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.oidcClients[client.ID] != nil {
		return service.ErrAlreadyExists
	}
	if len(r.oidcClients) >= service.MaxOIDCClientsPerProject {
		return service.ErrOIDCClientLimit
	}
	r.oidcClients[client.ID] = client.Clone()
	return nil
}

func (r *Repo) GetOIDCClient(_ context.Context, id string) (*service.OIDCClient, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.oidcClients[id].Clone(), nil
}

func (r *Repo) ListOIDCClients(_ context.Context, afterID string, limit int) ([]*service.OIDCClient, error) {
	if err := service.ValidateOIDCClientPage(afterID, limit); err != nil {
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	ids := make([]string, 0, len(r.oidcClients))
	for id := range r.oidcClients {
		if id > afterID {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	if len(ids) > limit {
		ids = ids[:limit]
	}
	out := make([]*service.OIDCClient, 0, len(ids))
	for _, id := range ids {
		out = append(out, r.oidcClients[id].Clone())
	}
	return out, nil
}

func (r *Repo) UpdateOIDCClient(_ context.Context, client *service.OIDCClient, expectedRevision int64) error {
	if err := service.ValidateOIDCClientUpdate(client, expectedRevision); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	stored := r.oidcClients[client.ID]
	if stored == nil {
		return service.ErrNotFound
	}
	if stored.Revision != expectedRevision {
		return service.ErrOIDCClientRevision
	}
	if stored.Type != client.Type || stored.CreatedAtMs != client.CreatedAtMs {
		return service.ErrInvalidArgument
	}
	r.oidcClients[client.ID] = client.Clone()
	return nil
}

func (r *Repo) CreateOIDCAuthorization(_ context.Context, a *service.OIDCAuthorization, caps service.OIDCPendingCaps) error {
	if err := service.ValidateNewOIDCAuthorization(a); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.oidcClients[a.ClientID] == nil {
		return service.ErrNotFound
	}
	if r.oidcAuthorizations[a.ID] != nil {
		return service.ErrAlreadyExists
	}
	pending, fromRequester := 0, 0
	for _, held := range r.oidcAuthorizations {
		if held.ClientID == a.ClientID && held.Status == service.OIDCAuthorizationPending && held.RevokedAtMs == 0 && held.ExpiresAtMs > a.CreatedAtMs {
			pending++
			if held.RequesterDigest == a.RequesterDigest {
				fromRequester++
			}
		}
	}
	if pending >= caps.PerClient || fromRequester >= caps.PerRequester {
		return service.ErrOIDCPendingLimit
	}
	r.oidcAuthorizations[a.ID] = a.Clone()
	return nil
}

func (r *Repo) GetOIDCAuthorization(_ context.Context, id string) (*service.OIDCAuthorization, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.oidcAuthorizations[id].Clone(), nil
}

func (r *Repo) FindOIDCAuthorizationByCode(_ context.Context, codeHash string) (*service.OIDCAuthorization, error) {
	return r.findOIDCAuthorization(func(a *service.OIDCAuthorization) bool { return codeHash != "" && a.CodeHash == codeHash }), nil
}

func (r *Repo) FindOIDCAuthorizationByAccessToken(_ context.Context, accessTokenHash string) (*service.OIDCAuthorization, error) {
	return r.findOIDCAuthorization(func(a *service.OIDCAuthorization) bool {
		return accessTokenHash != "" && a.AccessTokenHash == accessTokenHash
	}), nil
}

func (r *Repo) findOIDCAuthorization(match func(*service.OIDCAuthorization) bool) *service.OIDCAuthorization {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, a := range r.oidcAuthorizations {
		if match(a) {
			return a.Clone()
		}
	}
	return nil
}

func (r *Repo) MutateOIDCAuthorization(_ context.Context, id string, m service.OIDCAuthorizationMutation) (*service.OIDCAuthorization, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	next, err := service.ApplyOIDCAuthorizationMutation(r.oidcAuthorizations[id], m)
	if next != nil && (err == nil || errors.Is(err, service.ErrOIDCCodeReused)) {
		r.oidcAuthorizations[id] = next.Clone()
	}
	return next, err
}

func (r *Repo) GetOIDCConsent(_ context.Context, userID, clientID string) (*service.OIDCConsent, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.oidcConsents[[2]string{userID, clientID}].Clone(), nil
}

func (r *Repo) PutOIDCConsent(_ context.Context, consent *service.OIDCConsent) error {
	if err := service.ValidateOIDCConsent(consent); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.oidcClients[consent.ClientID] == nil {
		return service.ErrNotFound
	}
	r.oidcConsents[[2]string{consent.UserID, consent.ClientID}] = consent.Clone()
	return nil
}

func (r *Repo) DeleteExpiredOIDCAuthorizations(_ context.Context, beforeMs int64, limit int) error {
	if limit < 1 || limit > service.MaxUserListLimit {
		return service.ErrInvalidArgument
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	expired := make([]*service.OIDCAuthorization, 0)
	for _, a := range r.oidcAuthorizations {
		if a.RetainUntilMs < beforeMs {
			expired = append(expired, a)
		}
	}
	sort.Slice(expired, func(i, j int) bool {
		if expired[i].RetainUntilMs != expired[j].RetainUntilMs {
			return expired[i].RetainUntilMs < expired[j].RetainUntilMs
		}
		return expired[i].ID < expired[j].ID
	})
	if len(expired) > limit {
		expired = expired[:limit]
	}
	for _, a := range expired {
		delete(r.oidcAuthorizations, a.ID)
	}
	return nil
}
